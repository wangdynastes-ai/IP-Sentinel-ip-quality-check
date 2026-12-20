import { isIPv4, isIPv6 } from './ipUtils.js';

const FEED_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours

// Bogon prefixes to strip from FireHOL L1 (handled separately by checkSpecialIp)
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

function ipv4ToUint32(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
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
 * Compact newline-framed string blobs (`\nIP\n`), O(1) prefix-indexed VPN maps, and fast bitwise CIDR arrays.
 * Keeps CPU under ~3ms on Cloudflare Workers Free while checking 115,000+ live threat, commercial VPN, and open-proxy indicators.
 */
const ipFeeds = {
  torExit: {
    label: 'Tor',
    url: 'https://check.torproject.org/torbulkexitlist',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  blocklistDe: {
    label: 'Blocklist.de',
    url: 'https://lists.blocklist.de/lists/all.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  cinsArmy: {
    label: 'CINS',
    url: 'https://cinsscore.com/list/ci-badguys.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  emergingThreats: {
    label: 'ET-Compromised',
    url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  ipsum: {
    label: 'IPsum-L3+',
    url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  greenSnow: {
    label: 'GreenSnow',
    url: 'https://blocklist.greensnow.co/greensnow.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  feodoC2: {
    label: 'Feodo-C2',
    url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
};

const proxyFeeds = {
  monosans: {
    label: 'Proxy-Monosans',
    format: 'url',
    url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  proxifly: {
    label: 'Proxy-Proxifly',
    format: 'url',
    url: 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  speedxSocks5: {
    label: 'Proxy-SpeedX',
    format: 'ipport',
    url: 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
  fireholSocks30d: {
    label: 'Proxy-SOCKS30d',
    format: 'ip',
    url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/socks_proxy_30d.ipset',
    blob: '',
    count: 0,
    updatedAt: 0,
    loading: null,
  },
};

const mullvadFeed = {
  url: 'https://api.mullvad.net/www/relays/all/',
  byIp: new Map(),
  byPrefix24: new Map(),
  updatedAt: 0,
  loading: null,
};

const nordvpnFeed = {
  url: 'https://api.nordvpn.com/v1/servers?limit=0&fields[servers.station]&fields[servers.hostname]',
  byIp: new Map(),
  byPrefix24: new Map(),
  updatedAt: 0,
  loading: null,
};

const ivpnFeed = {
  url: 'https://api.ivpn.net/v5/servers.json',
  byIp: new Map(),
  byPrefix24: new Map(),
  updatedAt: 0,
  loading: null,
};

const cidrFeeds = {
  spamhausDrop: {
    url: 'https://www.spamhaus.org/drop/drop.txt',
    entries: [],
    updatedAt: 0,
    loading: null,
  },
  fireholL1: {
    url: 'https://iplists.firehol.org/files/firehol_level1.netset',
    entries: [],
    updatedAt: 0,
    loading: null,
  },
  x4bnetVpn: {
    url: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt',
    entries: [],
    updatedAt: 0,
    loading: null,
  },
};

// Compact typed-array CIDR table for 46,000+ global datacenter/cloud/VPS IPv4 ranges (~370 KB RAM, ~0.06ms lookup)
const x4bnetDcFeed = {
  url: 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt',
  nets: null,
  masks: null,
  lens: null,
  count: 0,
  updatedAt: 0,
  loading: null,
};

function uint32ToIpv4(n) {
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

function matchTypedCidrFeed(ip, feed) {
  if (!isIPv4(ip) || !feed.nets || !feed.count) return null;
  const ipInt = ipv4ToUint32(ip);
  if (ipInt === null) return null;
  const { nets, masks, lens, count } = feed;
  for (let i = 0; i < count; i += 1) {
    if (((ipInt & masks[i]) >>> 0) === nets[i]) {
      return { cidr: `${uint32ToIpv4(nets[i])}/${lens[i]}` };
    }
  }
  return null;
}

async function loadX4bnetDcFeed() {
  const now = Date.now();
  if (x4bnetDcFeed.count > 0 && now - x4bnetDcFeed.updatedAt < FEED_TTL_MS) {
    return x4bnetDcFeed;
  }
  if (x4bnetDcFeed.loading) return x4bnetDcFeed.loading;

  x4bnetDcFeed.loading = (async () => {
    try {
      const res = await fetch(x4bnetDcFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.6' },
        cf: { cacheTtl: 21600, cacheEverything: true },
        signal: AbortSignal.timeout(7000),
      });
      if (!res.ok) return x4bnetDcFeed;
      const text = await res.text();
      const lines = text.split(/\r?\n/);
      const nets = new Uint32Array(lines.length);
      const masks = new Uint32Array(lines.length);
      const lens = new Uint8Array(lines.length);
      let n = 0;
      for (let i = 0; i < lines.length; i += 1) {
        const s = lines[i].trim();
        if (!s || s[0] === '#' || s[0] === ';') continue;
        const slash = s.indexOf('/');
        const ipPart = slash === -1 ? s : s.slice(0, slash);
        const plen = slash === -1 ? 32 : Number(s.slice(slash + 1));
        if (Number.isNaN(plen) || plen < 8 || plen > 32) continue;
        const ipInt = ipv4ToUint32(ipPart);
        if (ipInt === null) continue;
        const mask = plen === 0 ? 0 : ((0xffffffff << (32 - plen)) >>> 0);
        nets[n] = (ipInt & mask) >>> 0;
        masks[n] = mask;
        lens[n] = plen;
        n += 1;
      }
      if (n > 0) {
        x4bnetDcFeed.nets = nets.subarray(0, n);
        x4bnetDcFeed.masks = masks.subarray(0, n);
        x4bnetDcFeed.lens = lens.subarray(0, n);
        x4bnetDcFeed.count = n;
        x4bnetDcFeed.updatedAt = Date.now();
      }
    } catch {
      // keep previous cache
    } finally {
      x4bnetDcFeed.loading = null;
    }
    return x4bnetDcFeed;
  })();

  return x4bnetDcFeed.loading;
}

function blobHasIp(blob, ip) {
  if (!blob) return false;
  return blob.includes(`\n${ip}\n`);
}

function findOpenProxyInUrlBlob(blob, ip, source) {
  if (!blob) return null;
  // Format: socks5://1.2.3.4:1080 or http://1.2.3.4:8080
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

function findOpenProxyInIpPortBlob(blob, ip, protocol, source) {
  if (!blob) return null;
  const needle = `\n${ip}:`;
  const idx = blob.indexOf(needle);
  if (idx === -1) return null;
  const lineEnd = blob.indexOf('\n', idx + 1);
  const line = blob.slice(idx + 1, lineEnd === -1 ? undefined : lineEnd).trim();
  const port = Number(line.slice(line.indexOf(':') + 1)) || null;
  return { protocol, port, source };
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

async function loadIpFeed(key) {
  const feed = ipFeeds[key];
  const now = Date.now();
  if (feed.blob && now - feed.updatedAt < FEED_TTL_MS) return feed;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.5' },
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
      if (approx > 0 || key === 'feodoC2') {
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

async function loadProxyFeed(key) {
  const feed = proxyFeeds[key];
  const now = Date.now();
  if (feed.blob && now - feed.updatedAt < FEED_TTL_MS) return feed;
  if (feed.loading) return feed.loading;

  feed.loading = (async () => {
    try {
      const res = await fetch(feed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.5' },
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

async function loadMullvadFeed() {
  const now = Date.now();
  if (mullvadFeed.byIp.size > 0 && now - mullvadFeed.updatedAt < FEED_TTL_MS) {
    return mullvadFeed;
  }
  if (mullvadFeed.loading) return mullvadFeed.loading;

  mullvadFeed.loading = (async () => {
    try {
      const res = await fetch(mullvadFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.5', Accept: 'application/json' },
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
  if (nordvpnFeed.byIp.size > 0 && now - nordvpnFeed.updatedAt < FEED_TTL_MS) {
    return nordvpnFeed;
  }
  if (nordvpnFeed.loading) return nordvpnFeed.loading;

  nordvpnFeed.loading = (async () => {
    try {
      const res = await fetch(nordvpnFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.5', Accept: 'application/json' },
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
            next.set(s.station, {
              hostname: s.hostname || null,
              provider: 'NordVPN',
            });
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
  if (ivpnFeed.byIp.size > 0 && now - ivpnFeed.updatedAt < FEED_TTL_MS) {
    return ivpnFeed;
  }
  if (ivpnFeed.loading) return ivpnFeed.loading;

  ivpnFeed.loading = (async () => {
    try {
      const res = await fetch(ivpnFeed.url, {
        headers: { 'User-Agent': 'IP-Sentinel/3.5', Accept: 'application/json' },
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
        headers: { 'User-Agent': 'IP-Sentinel/3.5' },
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

export function warmThreatFeeds() {
  Promise.allSettled([
    ...Object.keys(ipFeeds).map((k) => loadIpFeed(k)),
    ...Object.keys(proxyFeeds).map((k) => loadProxyFeed(k)),
    ...Object.keys(cidrFeeds).map((k) => loadCidrFeed(k)),
    loadX4bnetDcFeed(),
    loadMullvadFeed(),
    loadNordVpnFeed(),
    loadIvpnFeed(),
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
    collectPrefixHitsFromBlob(f.blob, prefixDot, ip, f.label, neighborMap);
  }

  const proxyNeighborMap = new Map();
  for (const pf of proxyListFeeds) {
    if (pf.format === 'url') {
      collectProxyNeighborsFromUrlBlob(pf.blob, prefixDot, ip, pf.label, proxyNeighborMap);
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
    if (hits.includes('Tor')) torNeighbors += 1;
    if (hits.some((tag) => tag !== 'Tor')) attackNeighbors += 1;
    if (sampleNeighbors.length < 10) {
      sampleNeighbors.push({ ip: neighborIp, feeds: hits });
    }
  }

  const proxyNeighbors = proxyNeighborMap.size;
  const vpnNeighbors = vpnNeighborMap.size;

  // Include proxy/VPN neighbor samples when threat samples have room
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

export async function checkThreatFeeds(ip) {
  const [
    torExit,
    blocklistDe,
    cinsArmy,
    emergingThreats,
    ipsum,
    greenSnow,
    feodoC2,
    monosans,
    proxifly,
    speedxSocks5,
    fireholSocks30d,
    mullvadLoaded,
    nordvpnLoaded,
    ivpnLoaded,
    spamhausDropEntries,
    fireholL1Entries,
    x4bnetVpnEntries,
    x4bnetDcLoaded,
  ] = await Promise.all([
    loadIpFeed('torExit'),
    loadIpFeed('blocklistDe'),
    loadIpFeed('cinsArmy'),
    loadIpFeed('emergingThreats'),
    loadIpFeed('ipsum'),
    loadIpFeed('greenSnow'),
    loadIpFeed('feodoC2'),
    loadProxyFeed('monosans'),
    loadProxyFeed('proxifly'),
    loadProxyFeed('speedxSocks5'),
    loadProxyFeed('fireholSocks30d'),
    loadMullvadFeed(),
    loadNordVpnFeed(),
    loadIvpnFeed(),
    loadCidrFeed('spamhausDrop'),
    loadCidrFeed('fireholL1'),
    loadCidrFeed('x4bnetVpn'),
    loadX4bnetDcFeed(),
  ]);

  const ipLower = ip.toLowerCase();
  const spamhausDropMatch = matchCidrList(ip, spamhausDropEntries);
  const fireholL1Match = matchCidrList(ip, fireholL1Entries);
  const x4bnetVpnMatch = matchCidrList(ip, x4bnetVpnEntries);
  const x4bnetDcMatch = matchTypedCidrFeed(ip, x4bnetDcLoaded);
  const mullvadMatch = mullvadLoaded.byIp.get(ipLower) || null;
  const nordvpnMatch = nordvpnLoaded.byIp.get(ip) || null;
  const ivpnMatch = ivpnLoaded.byIp.get(ip) || null;

  const openProxyMatch =
    findOpenProxyInUrlBlob(monosans.blob, ip, 'Monosans') ||
    findOpenProxyInUrlBlob(proxifly.blob, ip, 'Proxifly') ||
    findOpenProxyInIpPortBlob(speedxSocks5.blob, ip, 'SOCKS5', 'TheSpeedX') ||
    (blobHasIp(fireholSocks30d.blob, ip) ? { protocol: 'SOCKS', port: null, source: 'FireHOL-30d' } : null) ||
    null;

  const loadedThreatFeeds = [torExit, blocklistDe, cinsArmy, emergingThreats, ipsum, greenSnow, feodoC2];
  const loadedProxyFeeds = [monosans, proxifly, fireholSocks30d];
  const loadedVpnFeeds = [mullvadLoaded, nordvpnLoaded, ivpnLoaded];
  const subnetContamination = analyzeSubnetContamination(
    ip,
    loadedThreatFeeds,
    loadedProxyFeeds,
    loadedVpnFeeds,
    spamhausDropMatch,
    fireholL1Match
  );

  const openProxyTotalCount = monosans.count + proxifly.count + speedxSocks5.count + fireholSocks30d.count;
  const officialVpnTotalCount = mullvadLoaded.byIp.size + nordvpnLoaded.byIp.size + ivpnLoaded.byIp.size;

  return {
    torExitListed: blobHasIp(torExit.blob, ip),
    blocklistDeActiveAttacker: blobHasIp(blocklistDe.blob, ip),
    cinsArmyThreatActor: blobHasIp(cinsArmy.blob, ip),
    emergingThreatsCompromised: blobHasIp(emergingThreats.blob, ip),
    ipsumListed: blobHasIp(ipsum.blob, ip),
    greenSnowAttacker: blobHasIp(greenSnow.blob, ip),
    feodoBotnetC2: blobHasIp(feodoC2.blob, ip),
    spamhausDrop: spamhausDropMatch
      ? { listed: true, cidr: spamhausDropMatch.cidr, sbl: spamhausDropMatch.meta }
      : { listed: false, cidr: null, sbl: null },
    fireholL1: fireholL1Match
      ? { listed: true, cidr: fireholL1Match.cidr }
      : { listed: false, cidr: null },
    x4bnetVpn: x4bnetVpnMatch
      ? { listed: true, cidr: x4bnetVpnMatch.cidr }
      : { listed: false, cidr: null },
    x4bnetDc: x4bnetDcMatch
      ? { listed: true, cidr: x4bnetDcMatch.cidr }
      : { listed: false, cidr: null },
    mullvadVpn: mullvadMatch
      ? { listed: true, ...mullvadMatch }
      : { listed: false, hostname: null, provider: null, type: null, city: null },
    nordVpn: nordvpnMatch
      ? { listed: true, ...nordvpnMatch }
      : { listed: false, hostname: null, provider: null },
    ivpn: ivpnMatch
      ? { listed: true, ...ivpnMatch }
      : { listed: false, hostname: null, provider: null, type: null, city: null },
    openProxy: openProxyMatch
      ? { listed: true, ...openProxyMatch }
      : { listed: false, protocol: null, port: null, source: null },
    subnetContamination,
    feedStats: {
      torExitCount: torExit.count,
      blocklistDeCount: blocklistDe.count,
      cinsArmyCount: cinsArmy.count,
      emergingThreatsCount: emergingThreats.count,
      ipsumCount: ipsum.count,
      greenSnowCount: greenSnow.count,
      feodoC2Count: feodoC2.count,
      spamhausDropCount: spamhausDropEntries.length,
      fireholL1Count: fireholL1Entries.length,
      x4bnetVpnCount: x4bnetVpnEntries.length,
      x4bnetDcCount: x4bnetDcLoaded.count,
      mullvadCount: mullvadLoaded.byIp.size,
      nordVpnCount: nordvpnLoaded.byIp.size,
      ivpnCount: ivpnLoaded.byIp.size,
      officialVpnCount: officialVpnTotalCount,
      openProxyCount: openProxyTotalCount,
      totalEntries:
        torExit.count +
        blocklistDe.count +
        cinsArmy.count +
        emergingThreats.count +
        ipsum.count +
        greenSnow.count +
        feodoC2.count +
        spamhausDropEntries.length +
        fireholL1Entries.length +
        x4bnetVpnEntries.length +
        x4bnetDcLoaded.count +
        officialVpnTotalCount +
        openProxyTotalCount,
    },
  };
}

export function getFeedSummary() {
  return {
    torExit: { count: ipFeeds.torExit.count, updatedAt: ipFeeds.torExit.updatedAt },
    blocklistDe: { count: ipFeeds.blocklistDe.count, updatedAt: ipFeeds.blocklistDe.updatedAt },
    cinsArmy: { count: ipFeeds.cinsArmy.count, updatedAt: ipFeeds.cinsArmy.updatedAt },
    emergingThreats: { count: ipFeeds.emergingThreats.count, updatedAt: ipFeeds.emergingThreats.updatedAt },
    ipsum: { count: ipFeeds.ipsum.count, updatedAt: ipFeeds.ipsum.updatedAt },
    greenSnow: { count: ipFeeds.greenSnow.count, updatedAt: ipFeeds.greenSnow.updatedAt },
    feodoC2: { count: ipFeeds.feodoC2.count, updatedAt: ipFeeds.feodoC2.updatedAt },
    spamhausDrop: { count: cidrFeeds.spamhausDrop.entries.length, updatedAt: cidrFeeds.spamhausDrop.updatedAt },
    fireholL1: { count: cidrFeeds.fireholL1.entries.length, updatedAt: cidrFeeds.fireholL1.updatedAt },
    x4bnetVpn: { count: cidrFeeds.x4bnetVpn.entries.length, updatedAt: cidrFeeds.x4bnetVpn.updatedAt },
    x4bnetDc: { count: x4bnetDcFeed.count, updatedAt: x4bnetDcFeed.updatedAt },
    mullvad: { count: mullvadFeed.byIp.size, updatedAt: mullvadFeed.updatedAt },
    nordVpn: { count: nordvpnFeed.byIp.size, updatedAt: nordvpnFeed.updatedAt },
    ivpn: { count: ivpnFeed.byIp.size, updatedAt: ivpnFeed.updatedAt },
    openProxies: {
      count:
        proxyFeeds.monosans.count +
        proxyFeeds.proxifly.count +
        proxyFeeds.speedxSocks5.count +
        proxyFeeds.fireholSocks30d.count,
    },
  };
}

export async function getLiveAttackerSample() {
  const [blocklistFeed, cinsFeed] = await Promise.all([loadIpFeed('blocklistDe'), loadIpFeed('cinsArmy')]);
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
