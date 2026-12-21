import { isIP, isIPv4 } from './ipUtils.js';

async function fetchJson(url, options = {}, timeoutMs = 5500) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      ...options,
      headers: {
        'User-Agent': 'IP-Sentinel/1.0 (+https://localhost)',
        Accept: 'application/json',
        ...(options.headers || {}),
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Date.now() - t0;
    if (!res.ok) {
      return { ok: false, status: res.status, latencyMs, data: null, error: `HTTP ${res.status}` };
    }
    const data = await res.json();
    return { ok: true, status: res.status, latencyMs, data, error: null };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - t0,
      data: null,
      error: err.name === 'TimeoutError' ? '请求超时' : err.message,
    };
  }
}

export async function fetchIpApi(ip, lang = 'zh-CN') {
  const fields = [
    'status', 'message', 'continent', 'continentCode', 'country', 'countryCode',
    'region', 'regionName', 'city', 'zip', 'lat', 'lon', 'timezone', 'offset',
    'isp', 'org', 'as', 'asname', 'reverse', 'mobile', 'proxy', 'hosting', 'query',
  ].join(',');
  const apiLang = lang === 'ja' ? 'ja' : lang === 'en' ? 'en' : 'zh-CN';
  const res = await fetchJson(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${fields}&lang=${apiLang}`, {}, 5000);
  if (res.ok && res.data?.status !== 'success') {
    return { ...res, ok: false, error: res.data?.message || 'Query failed' };
  }
  return res;
}

export async function fetchIpWhoIs(ip) {
  const res = await fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 5000);
  if (res.ok && res.data?.success === false) {
    return { ...res, ok: false, error: res.data?.message || 'Query failed' };
  }
  return res;
}

export async function fetchGeoJs(ip) {
  const res = await fetchJson(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`, {}, 4500);
  if (res.ok && !res.data?.country_code) {
    return { ...res, ok: false, error: 'No GeoJS data' };
  }
  return res;
}

export async function fetchIpSb(ip) {
  const res = await fetchJson(`https://api.ip.sb/geoip/${encodeURIComponent(ip)}`, {}, 4500);
  if (res.ok && !res.data?.country_code) {
    return { ...res, ok: false, error: 'No IP.SB data' };
  }
  return res;
}

export async function fetchFreeIpApi(ip) {
  const res = await fetchJson(`https://freeipapi.com/api/json/${encodeURIComponent(ip)}`, {}, 4500);
  if (res.ok && !res.data?.countryCode) {
    return { ...res, ok: false, error: 'No FreeIPAPI data' };
  }
  return res;
}

export async function fetchIpLocation(ip) {
  const res = await fetchJson(`https://api.iplocation.net/?ip=${encodeURIComponent(ip)}`, {}, 4500);
  if (res.ok && (!res.data?.country_code2 || res.data.country_code2 === '-')) {
    return { ...res, ok: false, error: 'No IPLocation data' };
  }
  return res;
}

export async function fetchIpQuery(ip) {
  const res = await fetchJson(`https://api.ipquery.io/${encodeURIComponent(ip)}`, {}, 4500);
  if (res.ok && (!res.data || (!res.data.isp && !res.data.risk && !res.data.location))) {
    return { ...res, ok: false, error: 'Invalid IPQuery response' };
  }
  return res;
}

const peeringDbCache = new Map();
const PEERINGDB_TTL_MS = 12 * 60 * 60 * 1000;

export async function fetchPeeringDbAsn(asnRaw) {
  const num = String(asnRaw || '').replace(/^AS/i, '').trim();
  if (!/^\d+$/.test(num)) {
    return { ok: false, skipped: true, latencyMs: 0, data: null, error: 'Invalid ASN' };
  }
  const cached = peeringDbCache.get(num);
  if (cached && Date.now() - cached.ts < PEERINGDB_TTL_MS) {
    return { ok: true, status: 200, latencyMs: 0, data: cached.data, error: null, cached: true };
  }

  const started = Date.now();
  try {
    const res = await fetch(`https://www.peeringdb.com/api/net?asn=${encodeURIComponent(num)}`, {
      headers: { Accept: 'application/json', 'User-Agent': 'IP-Sentinel/3.7' },
      cf: { cacheTtl: 43200, cacheEverything: true },
      signal: AbortSignal.timeout(4000),
    });
    const latencyMs = Date.now() - started;
    if (!res.ok) {
      return { ok: false, status: res.status, latencyMs, data: null, error: `HTTP ${res.status}` };
    }
    const json = await res.json();
    const net = Array.isArray(json?.data) && json.data.length > 0 ? json.data[0] : null;
    const data = net
      ? {
          asn: `AS${num}`,
          name: net.name || null,
          aka: net.aka || null,
          infoType: net.info_type || null,
          infoScope: net.info_scope || null,
          website: net.website || null,
          found: true,
        }
      : { asn: `AS${num}`, name: null, aka: null, infoType: null, infoScope: null, website: null, found: false };

    peeringDbCache.set(num, { ts: Date.now(), data });
    if (peeringDbCache.size > 500) {
      peeringDbCache.delete(peeringDbCache.keys().next().value);
    }
    return { ok: true, status: 200, latencyMs, data, error: null };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - started,
      data: null,
      error: err.name === 'TimeoutError' || err.name === 'AbortError' ? 'Timeout' : err.message,
    };
  }
}

const asnTopologyCache = new Map();
const ASN_TOPOLOGY_TTL_MS = 12 * 60 * 60 * 1000;

/**
 * Deep BGP topology profiler for unknown / unlisted ASNs using RIPEstat `announced-prefixes` + `asn-neighbours`.
 * Reveals total announced IPv4 volume, /24 fragmentation ratio, stub-vs-carrier role, and upstream transit ASNs.
 */
export async function fetchRipeAsnTopology(asnRaw) {
  const num = String(asnRaw || '').replace(/^AS/i, '').trim();
  if (!/^\d+$/.test(num)) {
    return { ok: false, skipped: true, latencyMs: 0, data: null, error: 'Invalid ASN' };
  }
  const cached = asnTopologyCache.get(num);
  if (cached && Date.now() - cached.ts < ASN_TOPOLOGY_TTL_MS) {
    return { ok: true, status: 200, latencyMs: 0, data: cached.data, error: null, cached: true };
  }

  const started = Date.now();
  try {
    const [prefRes, neighRes] = await Promise.all([
      fetch(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${encodeURIComponent(num)}`, {
        headers: { Accept: 'application/json', 'User-Agent': 'IP-Sentinel/3.7' },
        cf: { cacheTtl: 43200, cacheEverything: true },
        signal: AbortSignal.timeout(4000),
      }),
      fetch(`https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS${encodeURIComponent(num)}`, {
        headers: { Accept: 'application/json', 'User-Agent': 'IP-Sentinel/3.7' },
        cf: { cacheTtl: 43200, cacheEverything: true },
        signal: AbortSignal.timeout(4000),
      }),
    ]);

    const latencyMs = Date.now() - started;
    if (!prefRes.ok && !neighRes.ok) {
      return { ok: false, status: prefRes.status || neighRes.status, latencyMs, data: null, error: 'RIPEstat topology failed' };
    }

    const prefJson = prefRes.ok ? await prefRes.json().catch(() => null) : null;
    const neighJson = neighRes.ok ? await neighRes.json().catch(() => null) : null;

    const prefixes = (prefJson?.data?.prefixes || []).map((p) => String(p.prefix || ''));
    let v4PrefixCount = 0;
    let v6PrefixCount = 0;
    let v4TotalIps = 0;
    let slash24Count = 0;

    for (const p of prefixes) {
      if (!p) continue;
      if (p.includes(':')) {
        v6PrefixCount += 1;
        continue;
      }
      const len = Number(p.split('/')[1]);
      if (!Number.isNaN(len) && len >= 8 && len <= 32) {
        v4PrefixCount += 1;
        v4TotalIps += 2 ** (32 - len);
        if (len >= 24) slash24Count += 1;
      }
    }

    const slash24Ratio = v4PrefixCount > 0 ? Math.round((slash24Count * 100) / v4PrefixCount) : 0;
    const counts = neighJson?.data?.neighbour_counts || {};
    const leftNeighbours = Number(counts.left) || 0;
    const rightNeighbours = Number(counts.right) || 0;
    const uniqueNeighbours = Number(counts.unique) || 0;
    const upstreamAsns = (neighJson?.data?.neighbours || [])
      .filter((n) => n.type === 'left' && n.asn)
      .map((n) => `AS${n.asn}`)
      .slice(0, 16);

    let profile = 'stub';
    if (rightNeighbours >= 5 && v4TotalIps >= 65536) {
      profile = 'major_carrier';
    } else if (rightNeighbours === 0 && v4PrefixCount >= 4 && slash24Ratio >= 70) {
      profile = 'fragmented_stub';
    } else if (rightNeighbours === 0 && v4TotalIps > 0 && v4TotalIps <= 8192) {
      profile = 'tiny_stub';
    } else if (rightNeighbours >= 1 || v4TotalIps >= 32768) {
      profile = 'regional_isp';
    }

    const data = {
      asn: `AS${num}`,
      v4PrefixCount,
      v6PrefixCount,
      v4TotalIps,
      slash24Count,
      slash24Ratio,
      leftNeighbours,
      rightNeighbours,
      uniqueNeighbours,
      upstreamAsns,
      profile,
    };

    asnTopologyCache.set(num, { ts: Date.now(), data });
    if (asnTopologyCache.size > 400) {
      asnTopologyCache.delete(asnTopologyCache.keys().next().value);
    }
    return { ok: true, status: 200, latencyMs, data, error: null };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - started,
      data: null,
      error: err.name === 'TimeoutError' || err.name === 'AbortError' ? 'Timeout' : err.message,
    };
  }
}

export async function fetchIpApiIs(ip) {
  return fetchJson(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`, {}, 5500);
}

export async function fetchIpInfo(ip) {
  const res = await fetchJson(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, {}, 4500);
  if (res.ok && res.data?.bogon) {
    return { ...res, data: { ...res.data, isBogon: true } };
  }
  return res;
}

export async function fetchRipeRpki(asn, prefix) {
  if (!asn || !prefix) {
    return { ok: false, skipped: true, latencyMs: 0, data: null, error: '缺少 ASN 或前缀' };
  }
  const asnNum = String(asn).replace(/^AS/i, '').trim();
  if (!/^\d+$/.test(asnNum)) {
    return { ok: false, skipped: true, latencyMs: 0, data: null, error: '无效 ASN' };
  }
  const url = `https://stat.ripe.net/data/rpki-validation/data.json?resource=${encodeURIComponent(asnNum)}&prefix=${encodeURIComponent(prefix)}`;
  const res = await fetchJson(url, {}, 3800);
  if (res.ok && res.data?.data) {
    return {
      ...res,
      data: {
        status: res.data.data.status || 'unknown', // valid | invalid | unknown
        prefix: res.data.data.prefix || prefix,
        origin: res.data.data.resource || asnNum,
        roas: res.data.data.validating_roas || [],
      },
    };
  }
  return res;
}

export async function fetchProxyCheck(ip, apiKey) {
  const keyParam = apiKey ? `&key=${encodeURIComponent(apiKey)}` : '';
  const url = `https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1&port=1&seen=1&days=7${keyParam}`;
  const res = await fetchJson(url, {}, 5500);
  if (res.ok && res.data) {
    if (res.data.status === 'error' || res.data.status === 'denied') {
      return { ...res, ok: false, error: res.data.message || res.data.status };
    }
    const record = res.data[ip];
    if (!record) return { ...res, ok: false, error: '无匹配记录' };
    return { ...res, data: record };
  }
  return res;
}

export async function fetchShodanInternetDB(ip) {
  if (!isIPv4(ip)) {
    return { ok: false, status: 0, latencyMs: 0, data: null, error: '仅支持 IPv4', skipped: true };
  }
  const res = await fetchJson(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {}, 5000);
  if (res.status === 404) {
    // 404 on Shodan InternetDB means no open ports / no indexed exposure (clean)
    return {
      ok: true,
      status: 404,
      latencyMs: res.latencyMs,
      data: { ip, ports: [], cpes: [], hostnames: [], tags: [], vulns: [], indexed: false },
      error: null,
    };
  }
  if (res.ok && res.data) {
    return { ...res, data: { ...res.data, indexed: true } };
  }
  return res;
}

export async function fetchSansIsc(ip) {
  const res = await fetchJson(`https://isc.sans.edu/api/ip/${encodeURIComponent(ip)}?json`, {}, 6000);
  if (res.ok && res.data?.ip) {
    return { ...res, data: res.data.ip };
  }
  return res;
}

export async function fetchStopForumSpam(ip) {
  const res = await fetchJson(`https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`, {}, 5000);
  if (res.ok && res.data?.ip) {
    return { ...res, data: res.data.ip };
  }
  return res;
}

export async function fetchRipeNetworkInfo(ip) {
  const res = await fetchJson(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, {}, 5500);
  if (res.ok && res.data?.data) {
    return { ...res, data: res.data.data };
  }
  return res;
}

export async function fetchRipeWhois(ip) {
  const res = await fetchJson(`https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(ip)}`, {}, 5000);
  let parsed = null;

  if (res.ok && res.data?.data) {
    const authorities = res.data.data.authorities || [];
    const allRecords = res.data.data.records || [];
    const kv = {};
    let abuseEmail = null;
    const descriptions = [];
    const remarks = [];

    for (const group of allRecords) {
      if (!Array.isArray(group)) continue;
      for (const item of group) {
        const k = String(item.key || '').toLowerCase();
        const v = String(item.value || '').trim();
        if (!v) continue;
        if (!kv[k]) kv[k] = v;
        if (k === 'descr' || k === 'orgname' || k === 'org-name') descriptions.push(v);
        if (k === 'remarks' || k === 'comment') remarks.push(v);
        if (
          !abuseEmail &&
          (k.includes('abuse') || k === 'e-mail' || k === 'email') &&
          v.includes('@')
        ) {
          abuseEmail = v;
        }
      }
    }

    parsed = {
      rir: (authorities[0] || kv.source || '').toUpperCase() || null,
      authorities: authorities.map((a) => String(a).toUpperCase()),
      country: (kv.country || '').toUpperCase() || null,
      netname: kv.netname || kv.nettype || null,
      inetnum: kv.inetnum || kv.inet6num || kv.netrange || kv.cidr || null,
      status: kv.status || kv.nettype || null,
      org: kv['org-name'] || kv.orgname || kv.org || descriptions[0] || null,
      descr: [...new Set(descriptions)].slice(0, 6),
      remarks: [...new Set(remarks)].slice(0, 6),
      abuseEmail,
      created: kv.created || kv.regdate || null,
      updated: kv['last-modified'] || kv.updated || null,
    };
  }

  // Fallback to ARIN RDAP bootstrap if RIPEstat timed out or omitted country
  if (!parsed || !parsed.country) {
    const rdapRes = await fetchJson(`https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`, {}, 4000);
    if (rdapRes.ok && rdapRes.data) {
      const d = rdapRes.data;
      const cidrs = (d.cidr0_cidrs || []).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`).join(', ');
      const regEv = (d.events || []).find((e) => e.eventAction === 'registration');
      const chgEv = (d.events || []).find((e) => e.eventAction === 'last changed');
      const rirFromPort43 = d.port43 ? String(d.port43).split('.')[1]?.toUpperCase() : 'ARIN';
      return {
        ok: true,
        status: rdapRes.status,
        latencyMs: res.latencyMs + rdapRes.latencyMs,
        error: null,
        data: {
          rir: parsed?.rir || rirFromPort43 || 'ARIN',
          authorities: parsed?.authorities?.length ? parsed.authorities : [rirFromPort43 || 'ARIN'],
          country: (d.country || parsed?.country || '').toUpperCase() || null,
          netname: parsed?.netname || d.name || null,
          inetnum: parsed?.inetnum || cidrs || (d.startAddress && d.endAddress ? `${d.startAddress} - ${d.endAddress}` : null),
          status: parsed?.status || d.type || null,
          org: parsed?.org || d.name || null,
          descr: parsed?.descr || [],
          remarks: parsed?.remarks || (d.remarks || []).flatMap((r) => r.description || []).slice(0, 6),
          abuseEmail: parsed?.abuseEmail || null,
          created: parsed?.created || regEv?.eventDate || null,
          updated: parsed?.updated || chgEv?.eventDate || null,
        },
      };
    }
  }

  if (parsed) {
    return { ...res, data: parsed };
  }
  return res;
}

// Optional Pro API Providers (configured via .env or request headers)
export async function fetchAbuseIPDB(ip, apiKey) {
  if (!apiKey) return { ok: false, skipped: true, latencyMs: 0, data: null, error: '未配置密钥' };
  const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`;
  const res = await fetchJson(
    url,
    { headers: { Key: apiKey, Accept: 'application/json' } },
    6000
  );
  if (res.ok && res.data?.data) {
    return { ...res, data: res.data.data };
  }
  return res;
}

export async function fetchIPQS(ip, apiKey) {
  if (!apiKey) return { ok: false, skipped: true, latencyMs: 0, data: null, error: '未配置密钥' };
  const url = `https://ipqualityscore.com/api/json/ip/${encodeURIComponent(apiKey)}/${encodeURIComponent(ip)}?strictness=1&allow_public_access_points=true&lighter_penalties=false`;
  const res = await fetchJson(url, {}, 6000);
  if (res.ok && res.data?.success === false) {
    return { ...res, ok: false, error: res.data?.message || 'IPQS 查询失败' };
  }
  return res;
}

export async function fetchVirusTotal(ip, apiKey) {
  if (!apiKey) return { ok: false, skipped: true, latencyMs: 0, data: null, error: '未配置密钥' };
  const url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
  const res = await fetchJson(url, { headers: { 'x-apikey': apiKey } }, 6500);
  if (res.ok && res.data?.data?.attributes) {
    const attrs = res.data.data.attributes;
    return {
      ...res,
      data: {
        stats: attrs.last_analysis_stats || {},
        reputation: attrs.reputation ?? 0,
        asOwner: attrs.as_owner || null,
        network: attrs.network || null,
        tags: attrs.tags || [],
      },
    };
  }
  return res;
}

export async function detectServerPublicIp() {
  // Used when visitor connects via localhost / loopback so they still see their real public IP
  const reflectors = [
    async () => {
      const r = await fetchJson('https://api4.ipify.org?format=json', {}, 4000);
      return r.ok && r.data?.ip ? r.data.ip : null;
    },
    async () => {
      const res = await fetch('https://1.1.1.1/cdn-cgi/trace', { signal: AbortSignal.timeout(4000) });
      if (!res.ok) return null;
      const text = await res.text();
      const match = text.match(/^ip=(.+)$/m);
      return match ? match[1].trim() : null;
    },
    async () => {
      const r = await fetchJson('https://ipwho.is/', {}, 4000);
      return r.ok && r.data?.ip ? r.data.ip : null;
    },
  ];
  for (const fn of reflectors) {
    try {
      const ip = await fn();
      if (ip && isIP(ip)) return ip;
    } catch {
      // try next reflector
    }
  }
  return null;
}
