import { isIPv4, isIPv6 } from './ipUtils.js';

const DOH_ENDPOINTS = [
  'https://dns.google/resolve',
  'https://cloudflare-dns.com/dns-query',
];

export const RCODE_NAMES = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
};

/**
 * Per-zone official return code definitions.
 * classification values:
 *   - 'malicious'         : confirmed spam / abuse / attack / botnet / open-proxy / Tor blacklist hit
 *   - 'suspicious'        : suspected spam or mail-server misconfiguration (warning, not confirmed blacklist)
 *   - 'network_attribute' : non-malicious network attribute or neutral/positive reputation marker (e.g. SPFBL 127.0.0.4)
 *
 * Any A record returned outside a zone's explicit `codeMap` (except 127.255.255.x query-refused errors)
 * is strictly classified as 'unknown' (status: 'unknown_code') — NEVER inferred as a blacklist hit.
 */
export const DNSBL_ZONES = [
  {
    zone: 'bl.blocklist.de',
    name: 'Blocklist.de',
    category: 'attack',
    categoryLabel: '攻击 / 暴力破解',
    weight: 22,
    description: '实时 SSH/HTTP/Mail 暴力破解、漏洞扫描与 DDoS 攻击源',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'blocklist_de_2', detail: 'Active attacker reported via Fail2Ban / honeypot' },
      '127.0.0.21': { classification: 'malicious', codeKey: 'blocklist_de_21', detail: 'Active attacker (SSH / Mail / Web)' },
      '127.0.0.22': { classification: 'malicious', codeKey: 'blocklist_de_22', detail: 'Active attacker (Bruteforce / Scan)' },
    },
  },
  {
    zone: 'dnsbl.dronebl.org',
    name: 'DroneBL',
    category: 'botnet',
    categoryLabel: '僵尸网络 / 肉鸡',
    weight: 20,
    description: '僵尸网络控制端、DDoS 攻击肉鸡、开放代理与被入侵主机',
    codeMap: {
      '127.0.0.2': { classification: 'network_attribute', codeKey: 'dronebl_2', detail: 'DroneBL sample/test record' },
      '127.0.0.3': { classification: 'malicious', codeKey: 'dronebl_3', detail: 'IRC Drone' },
      '127.0.0.5': { classification: 'malicious', codeKey: 'dronebl_5', detail: 'Bottler / Botnet' },
      '127.0.0.6': { classification: 'malicious', codeKey: 'dronebl_6', detail: 'Unknown spambot or drone' },
      '127.0.0.7': { classification: 'malicious', codeKey: 'dronebl_7', detail: 'DDoS Drone' },
      '127.0.0.8': { classification: 'malicious', codeKey: 'dronebl_8', detail: 'SOCKS Proxy', proxyHint: true },
      '127.0.0.9': { classification: 'malicious', codeKey: 'dronebl_9', detail: 'HTTP Proxy', proxyHint: true },
      '127.0.0.10': { classification: 'malicious', codeKey: 'dronebl_10', detail: 'ProxyChain', proxyHint: true },
      '127.0.0.11': { classification: 'malicious', codeKey: 'dronebl_11', detail: 'Web Page Proxy', proxyHint: true },
      '127.0.0.12': { classification: 'suspicious', codeKey: 'dronebl_12', detail: 'Open DNS Resolver' },
      '127.0.0.13': { classification: 'malicious', codeKey: 'dronebl_13', detail: 'Brute force attackers' },
      '127.0.0.14': { classification: 'malicious', codeKey: 'dronebl_14', detail: 'Open Wingate Proxy', proxyHint: true },
      '127.0.0.15': { classification: 'malicious', codeKey: 'dronebl_15', detail: 'Compromised router / gateway' },
      '127.0.0.16': { classification: 'malicious', codeKey: 'dronebl_16', detail: 'Autorooting worms' },
      '127.0.0.17': { classification: 'malicious', codeKey: 'dronebl_17', detail: 'Automatically determined botnet IPs' },
      '127.0.0.18': { classification: 'suspicious', codeKey: 'dronebl_18', detail: 'DNS/MX type hostname detected on IRC' },
      '127.0.0.19': { classification: 'malicious', codeKey: 'dronebl_19', detail: 'Abused VPN services', proxyHint: true },
    },
  },
  {
    zone: 'rbl.interserver.net',
    name: 'InterServer RBL',
    category: 'attack',
    categoryLabel: 'Web 攻击 / 扫描',
    weight: 14,
    description: 'Web 应用扫描、CMS 暴力破解与自动化攻击节点',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'interserver_2', detail: 'Active web / brute-force / spam abuse source' },
    },
  },
  {
    zone: 'all.s5h.net',
    name: 'S5H All',
    category: 'proxy',
    categoryLabel: '开放代理 / 入侵',
    weight: 14,
    description: '开放代理、被利用跳板机与恶意连接源',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 's5h_2', detail: 'Open proxy, exploited host, or active abuse source' },
    },
  },
  {
    zone: 'tor.dan.me.uk',
    name: 'Dan.me.uk Tor',
    category: 'tor',
    categoryLabel: 'Tor 匿名节点',
    weight: 15,
    description: 'Tor 出口与中继节点实时 DNS 列表',
    codeMap: {
      '127.0.0.100': { classification: 'malicious', codeKey: 'dan_tor_100', detail: 'Active Tor exit / relay node' },
    },
  },
  {
    zone: 'bl.spamcop.net',
    name: 'SpamCop',
    category: 'abuse',
    categoryLabel: '垃圾邮件 / 滥用',
    weight: 12,
    description: '高频垃圾邮件与用户举报的滥用 IP',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'spamcop_2', detail: 'Confirmed spam reports / spamtrap hits' },
    },
  },
  {
    zone: 'b.barracudacentral.org',
    name: 'Barracuda BRBL',
    category: 'abuse',
    categoryLabel: '综合信誉黑名单',
    weight: 14,
    description: 'Barracuda 信誉库标记的恶意发件或滥用主机',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'barracuda_2', detail: 'Poor sender reputation / confirmed spam source' },
    },
  },
  {
    zone: 'psbl.surriel.com',
    name: 'PSBL',
    category: 'abuse',
    categoryLabel: '被动陷阱黑名单',
    weight: 10,
    description: '命中蜜罐陷阱的自动化垃圾发送源',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'psbl_2', detail: 'Hit passive spamtrap' },
    },
  },
  {
    zone: 'dnsbl-1.uceprotect.net',
    name: 'UCEPROTECT L1',
    category: 'abuse',
    categoryLabel: '单 IP 滥用黑名单',
    weight: 10,
    description: '单主机直接触发的滥用与恶意投递行为',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'uceprotect_2', detail: 'Single-IP direct spam or abuse' },
    },
  },
  {
    zone: 'bl.0spam.org',
    name: '0spam',
    category: 'abuse',
    categoryLabel: '实时垃圾源',
    weight: 9,
    description: '0spam 实时监测到的恶意流量与滥用源',
    codeMap: {
      '127.0.0.1': { classification: 'malicious', codeKey: '0spam_1', detail: 'General spam / spamtrap hit' },
      '127.0.0.2': { classification: 'malicious', codeKey: '0spam_2', detail: 'Spam / abuse listing' },
      '127.0.0.6': { classification: 'malicious', codeKey: '0spam_6', detail: 'Open relay / proxy spam activity' },
      '127.0.0.7': { classification: 'malicious', codeKey: '0spam_7', detail: 'Malware / phishing / scam source' },
      '127.0.0.8': { classification: 'malicious', codeKey: '0spam_8', detail: 'Repeat spam offender' },
      '127.0.0.9': { classification: 'malicious', codeKey: '0spam_9', detail: 'Confirmed abusive sender' },
      '127.0.0.10': { classification: 'malicious', codeKey: '0spam_10', detail: 'Confirmed high-volume spammer' },
    },
  },
  {
    zone: 'bl.nordspam.com',
    name: 'NordSpam',
    category: 'abuse',
    categoryLabel: '欺诈 / 滥用',
    weight: 9,
    description: '垃圾邮件、钓鱼与高频滥用 IP 黑名单',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'nordspam_2', detail: 'Spam, phishing, or hijacked mail host' },
    },
  },
  {
    zone: 'truncate.gbudb.net',
    name: 'GBUdb Truncate',
    category: 'attack',
    categoryLabel: '高危恶意流量',
    weight: 15,
    description: '持续发送纯恶意/攻击流量的截断列表',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'gbudb_2', detail: 'Exclusively malicious / spam / malware traffic' },
    },
  },
  {
    zone: 'bl.mailspike.net',
    name: 'Mailspike',
    category: 'abuse',
    categoryLabel: '信誉评分黑名单',
    weight: 10,
    description: 'Mailspike 极低信誉/僵尸发件主机列表',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'mailspike_2', detail: 'Zero-hour distributed spam wave (Z)' },
      '127.0.0.10': { classification: 'malicious', codeKey: 'mailspike_10', detail: 'Worst possible reputation (L5)' },
      '127.0.0.11': { classification: 'malicious', codeKey: 'mailspike_11', detail: 'Very bad reputation (L4)' },
      '127.0.0.12': { classification: 'malicious', codeKey: 'mailspike_12', detail: 'Bad reputation (L3)' },
      '127.0.0.13': { classification: 'suspicious', codeKey: 'mailspike_13', detail: 'Suspicious sender reputation (L2)' },
      '127.0.0.14': { classification: 'network_attribute', codeKey: 'mailspike_14', detail: 'Neutral-low reputation (L1)' },
      '127.0.0.15': { classification: 'network_attribute', codeKey: 'mailspike_15', detail: 'Neutral baseline reputation (H0)' },
      '127.0.0.16': { classification: 'network_attribute', codeKey: 'mailspike_16', detail: 'Neutral-good reputation (H1)' },
      '127.0.0.17': { classification: 'network_attribute', codeKey: 'mailspike_17', detail: 'Good sender reputation (H2)' },
      '127.0.0.18': { classification: 'network_attribute', codeKey: 'mailspike_18', detail: 'Very good sender reputation (H3)' },
      '127.0.0.19': { classification: 'network_attribute', codeKey: 'mailspike_19', detail: 'Excellent sender reputation (H4)' },
      '127.0.0.20': { classification: 'network_attribute', codeKey: 'mailspike_20', detail: 'Highest sender reputation (H5)' },
    },
  },
  {
    zone: 'dnsbl.spfbl.net',
    name: 'SPFBL DNSBL',
    category: 'abuse',
    categoryLabel: '邮件信誉与网络属性',
    weight: 12,
    description: 'SPFBL 邮件信誉与住宅/动态/NAT 网络属性查询（区分 127.0.0.2 / .3 / .4）',
    codeMap: {
      '127.0.0.2': {
        classification: 'malicious',
        codeKey: 'spfbl_2',
        detail: '确认的垃圾邮件信誉问题 (Confirmed spam reputation issue)',
      },
      '127.0.0.3': {
        classification: 'suspicious',
        codeKey: 'spfbl_3',
        detail: '疑似垃圾邮件或邮件服务器配置问题 (Suspicious spam or mail server misconfiguration)',
      },
      '127.0.0.4': {
        classification: 'network_attribute',
        codeKey: 'spfbl_4',
        detail: '非邮件服务器、住宅网络、动态 IP 或 NAT 标记，非恶意黑名单 (No mail server / residential / dynamic IP / NAT)',
      },
    },
  },
  {
    zone: 'bl.spameatingmonkey.net',
    name: 'SpamEatingMonkey',
    category: 'abuse',
    categoryLabel: '综合信誉黑名单',
    weight: 10,
    description: 'SEM-BLACK 实时恶意活动与滥用黑名单',
    codeMap: {
      '127.0.0.2': { classification: 'malicious', codeKey: 'sem_2', detail: 'SEM-BLACK confirmed spam / malicious activity' },
    },
  },
];

function isTimeoutError(err) {
  if (!err) return false;
  if (err.name === 'TimeoutError' || err.name === 'AbortError' || err.code === 'ETIMEDOUT' || err.code === 'ABORT_ERR') {
    return true;
  }
  const msg = String(err.message || '').toLowerCase();
  return msg.includes('timed out') || msg.includes('timeout') || msg.includes('aborted');
}

function isQueryBlockedCode(code) {
  // RFC / DNSBL convention: 127.255.255.x indicates query blocked, rate-limited, or open-resolver policy rejection
  return typeof code === 'string' && code.startsWith('127.255.255.');
}

/**
 * Pure interpretation of raw DNSBL A-record return codes for a given zone config.
 * Never assumes every 127.0.0.x is a blacklist hit; preserves every raw code;
 * classifies unrecognized codes as 'unknown_code' without guessing.
 */
export function interpretDnsblCodes(zoneConfig, rawCodes = []) {
  const normalizedCodes = rawCodes.map((c) => String(c).trim()).filter(Boolean);
  const codeMap = zoneConfig?.codeMap || {};

  if (normalizedCodes.length === 0) {
    return {
      status: 'clean',
      classification: 'clean',
      listed: false,
      isSuspicious: false,
      isAttribute: false,
      isUnknownCode: false,
      rawCodes: [],
      codes: [],
      codeDetails: [],
      reason: null,
    };
  }

  // Check if all returned codes are DNSBL query-refused / rate-limit codes (127.255.255.x)
  if (normalizedCodes.every(isQueryBlockedCode)) {
    return {
      status: 'query_error',
      classification: 'error',
      dnsStatus: 'QUERY_BLOCKED',
      listed: false,
      isSuspicious: false,
      isAttribute: false,
      isUnknownCode: false,
      rawCodes: normalizedCodes,
      codes: normalizedCodes,
      codeDetails: normalizedCodes.map((code) => ({
        code,
        classification: 'error',
        codeKey: 'query_blocked',
        detail: `DNSBL query refused / rate-limited (${code})`,
      })),
      reason: `DNSBL query refused / rate-limited (${normalizedCodes.join(', ')})`,
    };
  }

  const codeDetails = normalizedCodes.map((code) => {
    if (isQueryBlockedCode(code)) {
      return {
        code,
        classification: 'error',
        codeKey: 'query_blocked',
        detail: `DNSBL query refused / rate-limited (${code})`,
      };
    }
    const mapped = codeMap[code];
    if (mapped) {
      return {
        code,
        classification: mapped.classification,
        codeKey: mapped.codeKey,
        detail: mapped.detail,
        proxyHint: Boolean(mapped.proxyHint),
      };
    }
    return {
      code,
      classification: 'unknown',
      codeKey: 'unknown_code',
      detail: `Unknown DNSBL return code (${code})`,
    };
  });

  const hasMalicious = codeDetails.some((d) => d.classification === 'malicious');
  const hasSuspicious = codeDetails.some((d) => d.classification === 'suspicious');
  const hasUnknown = codeDetails.some((d) => d.classification === 'unknown');
  const hasAttribute = codeDetails.some((d) => d.classification === 'network_attribute');

  let status = 'unknown_code';
  let classification = 'unknown';

  if (hasMalicious) {
    status = 'listed';
    classification = 'malicious';
  } else if (hasSuspicious) {
    status = 'suspicious';
    classification = 'suspicious';
  } else if (hasUnknown) {
    // Never silently swallow unrecognized codes even if mixed with attributes
    status = 'unknown_code';
    classification = 'unknown';
  } else if (hasAttribute) {
    status = 'attribute';
    classification = 'network_attribute';
  }

  const reason = codeDetails.map((d) => `${d.code}: ${d.detail}`).join(' | ');

  return {
    status,
    classification,
    listed: hasMalicious,
    isSuspicious: !hasMalicious && hasSuspicious,
    isAttribute: status === 'attribute',
    isUnknownCode: status === 'unknown_code',
    rawCodes: normalizedCodes,
    codes: normalizedCodes,
    codeDetails,
    reason,
  };
}

/**
 * Interpret a full DoH JSON response (or error object) for a DNSBL zone.
 * Explicitly distinguishes:
 *   - NXDOMAIN (Status === 3) -> status: 'clean', dnsStatus: 'NXDOMAIN'
 *   - NOERROR with no A records (Status === 0, empty Answer) -> status: 'clean', dnsStatus: 'NODATA'
 *   - NOERROR with A records -> delegated to interpretDnsblCodes()
 *   - Non-zero/non-3 DNS rcodes (SERVFAIL, REFUSED, FORMERR, etc.) -> status: 'query_error'
 *   - Timeout -> status: 'timeout'
 *   - Network / HTTP failure -> status: 'query_error'
 */
export function interpretDnsblResponse(zoneConfig, { dohData = null, error = null, errorType = null, dnsStatusOverride = null } = {}) {
  const base = {
    zone: zoneConfig.zone,
    name: zoneConfig.name,
    category: zoneConfig.category,
    categoryLabel: zoneConfig.categoryLabel,
    weight: zoneConfig.weight,
    description: zoneConfig.description,
  };

  if (error || errorType) {
    const isTimeout = errorType === 'timeout' || isTimeoutError(error);
    return {
      ...base,
      status: isTimeout ? 'timeout' : 'query_error',
      classification: isTimeout ? 'timeout' : 'error',
      dnsStatus: dnsStatusOverride || (isTimeout ? 'TIMEOUT' : 'QUERY_ERROR'),
      dnsRcode: null,
      listed: false,
      isSuspicious: false,
      isAttribute: false,
      isUnknownCode: false,
      rawCodes: [],
      codes: [],
      codeDetails: [],
      reason: error?.message || (isTimeout ? 'DNS query timed out' : 'DNS query failed'),
    };
  }

  if (!dohData || typeof dohData !== 'object') {
    return {
      ...base,
      status: 'query_error',
      classification: 'error',
      dnsStatus: 'INVALID_RESPONSE',
      dnsRcode: null,
      listed: false,
      isSuspicious: false,
      isAttribute: false,
      isUnknownCode: false,
      rawCodes: [],
      codes: [],
      codeDetails: [],
      reason: 'Empty or malformed DoH response',
    };
  }

  const rcode = typeof dohData.Status === 'number' ? dohData.Status : 0;
  const rcodeName = RCODE_NAMES[rcode] || `RCODE_${rcode}`;

  // NXDOMAIN (RFC 1035 RCODE 3): definitively not listed
  if (rcode === 3) {
    return {
      ...base,
      status: 'clean',
      classification: 'clean',
      dnsStatus: 'NXDOMAIN',
      dnsRcode: 3,
      listed: false,
      isSuspicious: false,
      isAttribute: false,
      isUnknownCode: false,
      rawCodes: [],
      codes: [],
      codeDetails: [],
      reason: null,
    };
  }

  // DNS server failure / refused / format error: NOT clean, NOT timeout -> query_error
  if (rcode !== 0) {
    return {
      ...base,
      status: 'query_error',
      classification: 'error',
      dnsStatus: rcodeName,
      dnsRcode: rcode,
      listed: false,
      isSuspicious: false,
      isAttribute: false,
      isUnknownCode: false,
      rawCodes: [],
      codes: [],
      codeDetails: [],
      reason: `DNS ${rcodeName} (RCODE ${rcode})`,
    };
  }

  // NOERROR (RCODE 0): extract A records (type === 1)
  const rawAnswers = (Array.isArray(dohData.Answer) ? dohData.Answer : [])
    .filter((a) => a && a.type === 1 && typeof a.data === 'string')
    .map((a) => a.data.trim())
    .filter(Boolean);

  if (rawAnswers.length === 0) {
    return {
      ...base,
      status: 'clean',
      classification: 'clean',
      dnsStatus: 'NODATA',
      dnsRcode: 0,
      listed: false,
      isSuspicious: false,
      isAttribute: false,
      isUnknownCode: false,
      rawCodes: [],
      codes: [],
      codeDetails: [],
      reason: null,
    };
  }

  const interpreted = interpretDnsblCodes(zoneConfig, rawAnswers);
  return {
    ...base,
    ...interpreted,
    dnsStatus: interpreted.dnsStatus || 'NOERROR',
    dnsRcode: 0,
  };
}

/**
 * Detailed DoH query distinguishing timeout vs HTTP/network query_error vs DNS rcode errors.
 * Falls back to secondary DoH endpoint on transport failure, timeout, HTTP error, or SERVFAIL/REFUSED.
 */
export async function dohQueryDetailed(name, type = 'A', timeoutMs = 4500, { fetchFn = fetch, endpoints = DOH_ENDPOINTS } = {}) {
  let lastFailure = null;

  for (const base of endpoints) {
    try {
      const url = `${base}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
      const res = await fetchFn(url, {
        headers: {
          Accept: 'application/dns-json',
          'User-Agent': 'IP-Sentinel/1.0',
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        lastFailure = {
          ok: false,
          errorType: 'query_error',
          dnsStatus: `HTTP_${res.status}`,
          error: new Error(`DoH HTTP ${res.status}`),
        };
        continue;
      }
      const data = await res.json();
      const rcode = typeof data?.Status === 'number' ? data.Status : 0;
      // Retry secondary DoH resolver if upstream returned SERVFAIL (2) or REFUSED (5)
      if (rcode === 2 || rcode === 5) {
        lastFailure = { ok: true, data };
        continue;
      }
      return { ok: true, data };
    } catch (err) {
      const timeout = isTimeoutError(err);
      lastFailure = {
        ok: false,
        errorType: timeout ? 'timeout' : 'query_error',
        dnsStatus: timeout ? 'TIMEOUT' : 'NETWORK_ERROR',
        error: err,
      };
    }
  }

  if (lastFailure?.ok) return lastFailure;
  return (
    lastFailure || {
      ok: false,
      errorType: 'query_error',
      dnsStatus: 'NETWORK_ERROR',
      error: new Error('DoH query failed'),
    }
  );
}

/**
 * Query DNS over HTTPS to bypass local Fake-IP proxies (e.g. 198.18.x.x)
 */
export async function dohQuery(name, type = 'A', timeoutMs = 4500) {
  const res = await dohQueryDetailed(name, type, timeoutMs);
  if (res.ok) return res.data;
  throw res.error || new Error('DoH query failed');
}

export async function resolveDomainToIPs(domain) {
  const clean = domain.trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  const [aRes, aaaaRes] = await Promise.allSettled([
    dohQuery(clean, 'A', 4500),
    dohQuery(clean, 'AAAA', 4500),
  ]);

  const ipv4 = [];
  const ipv6 = [];
  if (aRes.status === 'fulfilled' && Array.isArray(aRes.value?.Answer)) {
    for (const ans of aRes.value.Answer) {
      if (ans.type === 1 && isIPv4(ans.data)) ipv4.push(ans.data);
    }
  }
  if (aaaaRes.status === 'fulfilled' && Array.isArray(aaaaRes.value?.Answer)) {
    for (const ans of aaaaRes.value.Answer) {
      if (ans.type === 28 && isIPv6(ans.data)) ipv6.push(ans.data);
    }
  }
  return { domain: clean, ipv4: [...new Set(ipv4)], ipv6: [...new Set(ipv6)] };
}

function expandIPv6(ip) {
  const parts = ip.split('::');
  const left = parts[0] ? parts[0].split(':') : [];
  const right = parts[1] ? parts[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  const full = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
  return full.map((group) => group.padStart(4, '0')).join('');
}

export function ipToPtrDomain(ip) {
  if (isIPv4(ip)) {
    return `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  }
  if (isIPv6(ip)) {
    const hex = expandIPv6(ip);
    return `${hex.split('').reverse().join('.')}.ip6.arpa`;
  }
  return null;
}

export async function reverseDns(ip) {
  const ptrDomain = ipToPtrDomain(ip);
  if (!ptrDomain) return { ptr: null, fcrdnsVerified: false, fcrdnsIps: [] };
  try {
    const ptrRes = await dohQuery(ptrDomain, 'PTR', 4000);
    const ptrRecord = (ptrRes?.Answer || []).find((a) => a.type === 12);
    if (!ptrRecord?.data) {
      return { ptr: null, fcrdnsVerified: false, fcrdnsIps: [] };
    }
    const ptr = ptrRecord.data.replace(/\.$/, '');
    // Forward-Confirmed Reverse DNS (FCrDNS) check
    const fwdType = isIPv6(ip) ? 'AAAA' : 'A';
    const fwdRes = await dohQuery(ptr, fwdType, 4000).catch(() => null);
    const fcrdnsIps = (fwdRes?.Answer || [])
      .filter((a) => a.type === (fwdType === 'AAAA' ? 28 : 1))
      .map((a) => a.data);
    const fcrdnsVerified = fcrdnsIps.some((candidate) => candidate.toLowerCase() === ip.toLowerCase());
    return { ptr, fcrdnsVerified, fcrdnsIps };
  } catch {
    return { ptr: null, fcrdnsVerified: false, fcrdnsIps: [] };
  }
}

export async function checkDnsbls(ip, { skipTxt = false, queryFn = null, zones = DNSBL_ZONES } = {}) {
  if (!isIPv4(ip)) {
    return {
      supported: false,
      totalChecked: 0,
      listedCount: 0,
      suspiciousCount: 0,
      attributeCount: 0,
      unknownCount: 0,
      errorCount: 0,
      timeoutCount: 0,
      results: zones.map((z) => ({
        zone: z.zone,
        name: z.name,
        category: z.category,
        categoryLabel: z.categoryLabel,
        weight: z.weight,
        description: z.description,
        status: 'skipped',
        classification: 'skipped',
        dnsStatus: 'SKIPPED',
        dnsRcode: null,
        listed: false,
        isSuspicious: false,
        isAttribute: false,
        isUnknownCode: false,
        rawCodes: [],
        codes: [],
        codeDetails: [],
        reason: 'IPv4 专属黑名单（IPv6 自动跳过）',
        latencyMs: 0,
      })),
    };
  }

  const runQuery = queryFn || ((qName, qType, ms) => dohQueryDetailed(qName, qType, ms));
  const reversed = ip.split('.').reverse().join('.');

  const results = await Promise.all(
    zones.map(async (item) => {
      const t0 = Date.now();
      const queryName = `${reversed}.${item.zone}`;
      try {
        const res = await runQuery(queryName, 'A', 4200);
        let entry;
        if (res && res.ok === false) {
          entry = interpretDnsblResponse(item, {
            error: res.error,
            errorType: res.errorType,
            dnsStatusOverride: res.dnsStatus,
          });
        } else {
          const dohData = res && res.ok === true ? res.data : res;
          entry = interpretDnsblResponse(item, { dohData });
        }

        if ((entry.listed || entry.isSuspicious) && !skipTxt) {
          const txtRes = await runQuery(queryName, 'TXT', 2500).catch(() => null);
          const txtDataObj = txtRes && txtRes.ok === true ? txtRes.data : txtRes;
          const txtData = (txtDataObj?.Answer || [])
            .filter((a) => a.type === 16)
            .map((a) => String(a.data).replace(/^"|"$/g, ''))
            .join(' | ');
          if (txtData) {
            entry.txtRecord = txtData;
          }
        }

        return {
          ...entry,
          latencyMs: Date.now() - t0,
        };
      } catch (err) {
        const entry = interpretDnsblResponse(item, { error: err });
        return {
          ...entry,
          latencyMs: Date.now() - t0,
        };
      }
    })
  );

  const listedCount = results.filter((r) => r.status === 'listed').length;
  const suspiciousCount = results.filter((r) => r.status === 'suspicious').length;
  const attributeCount = results.filter((r) => r.status === 'attribute').length;
  const unknownCount = results.filter((r) => r.status === 'unknown_code').length;
  const errorCount = results.filter((r) => r.status === 'query_error').length;
  const timeoutCount = results.filter((r) => r.status === 'timeout').length;
  const totalChecked = results.filter((r) => !['query_error', 'timeout', 'skipped'].includes(r.status)).length;

  return {
    supported: true,
    totalChecked,
    listedCount,
    suspiciousCount,
    attributeCount,
    unknownCount,
    errorCount,
    timeoutCount,
    results,
  };
}

const DNSWL_CATEGORIES = {
  2: 'Financial Services',
  3: 'Email Service Providers',
  4: 'Organizations',
  5: 'Service / Network Providers (ISP)',
  6: 'Personal / Private Servers',
  7: 'Travel / Leisure',
  8: 'Public Sector / Government',
  9: 'Media / Tech Companies',
  10: 'Special Case',
  11: 'Education / Academic',
  12: 'Healthcare',
  13: 'Manufacturing / Industrial',
  14: 'Retail / Wholesale / Services',
  15: 'Email Marketing Providers',
};

const DNSWL_TRUST_LABELS = {
  0: 'Listed (Verified)',
  1: 'Low Trust',
  2: 'Medium Trust',
  3: 'High Trust',
};

/**
 * Pure parser for official DNSWL.org return codes (127.0.<category>.<trust>).
 * 127.0.0.255 indicates query blocked / rate-limited and is never treated as whitelisted.
 */
export function interpretDnswlResponse({ dohData = null, error = null, errorType = null } = {}) {
  if (error || errorType) {
    const isTimeout = errorType === 'timeout';
    return {
      zone: 'list.dnswl.org',
      listed: false,
      status: isTimeout ? 'timeout' : 'query_error',
      rawCode: null,
      categoryCode: null,
      categoryLabel: null,
      trustLevel: null,
      trustLabel: null,
      reason: isTimeout ? 'DNSWL query timeout' : String(error?.message || error || 'Query failed'),
    };
  }

  const rcode = typeof dohData?.Status === 'number' ? dohData.Status : null;
  if (rcode === 3) {
    return {
      zone: 'list.dnswl.org',
      listed: false,
      status: 'not_listed',
      rawCode: null,
      categoryCode: null,
      categoryLabel: null,
      trustLevel: null,
      trustLabel: null,
      reason: 'NXDOMAIN',
    };
  }
  if (rcode !== 0) {
    return {
      zone: 'list.dnswl.org',
      listed: false,
      status: 'query_error',
      rawCode: null,
      categoryCode: null,
      categoryLabel: null,
      trustLevel: null,
      trustLabel: null,
      reason: RCODE_NAMES[rcode] || `RCODE_${rcode}`,
    };
  }

  const aRecords = (dohData?.Answer || []).filter((a) => a.type === 1 && isIPv4(a.data)).map((a) => a.data);
  if (aRecords.length === 0) {
    return {
      zone: 'list.dnswl.org',
      listed: false,
      status: 'not_listed',
      rawCode: null,
      categoryCode: null,
      categoryLabel: null,
      trustLevel: null,
      trustLabel: null,
      reason: 'NODATA',
    };
  }

  const rawCode = aRecords[0];
  if (rawCode === '127.0.0.255' || rawCode.startsWith('127.255.255.')) {
    return {
      zone: 'list.dnswl.org',
      listed: false,
      status: 'query_error',
      rawCode,
      categoryCode: null,
      categoryLabel: null,
      trustLevel: null,
      trustLabel: null,
      reason: 'DNSWL rate limit / query refused',
    };
  }

  const parts = rawCode.split('.').map(Number);
  if (parts.length === 4 && parts[0] === 127 && parts[1] === 0 && parts[2] >= 2 && parts[2] <= 20 && parts[3] >= 0 && parts[3] <= 3) {
    const categoryCode = parts[2];
    const trustLevel = parts[3];
    return {
      zone: 'list.dnswl.org',
      listed: true,
      status: 'whitelisted',
      rawCode,
      categoryCode,
      categoryLabel: DNSWL_CATEGORIES[categoryCode] || `Category ${categoryCode}`,
      trustLevel,
      trustLabel: DNSWL_TRUST_LABELS[trustLevel] || `Trust ${trustLevel}`,
      reason: `${DNSWL_CATEGORIES[categoryCode] || 'Verified Organization'} (${DNSWL_TRUST_LABELS[trustLevel]})`,
    };
  }

  return {
    zone: 'list.dnswl.org',
    listed: false,
    status: 'unknown_code',
    rawCode,
    categoryCode: null,
    categoryLabel: null,
    trustLevel: null,
    trustLabel: null,
    reason: `Unknown DNSWL code ${rawCode}`,
  };
}

export async function checkDnswl(ip, { queryFn = null } = {}) {
  if (!isIPv4(ip)) {
    return {
      zone: 'list.dnswl.org',
      supported: false,
      listed: false,
      status: 'skipped',
      rawCode: null,
      categoryCode: null,
      categoryLabel: null,
      trustLevel: null,
      trustLabel: null,
      reason: 'IPv4 only',
      latencyMs: 0,
    };
  }

  const t0 = Date.now();
  // Prefer Cloudflare DoH first for list.dnswl.org because Google Public DNS often triggers DNSWL's 127.0.0.255 query limit
  const dnswlEndpoints = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'];
  const runQuery = queryFn || ((qName, qType, ms) => dohQueryDetailed(qName, qType, ms, { endpoints: dnswlEndpoints }));
  const reversed = ip.split('.').reverse().join('.');
  const queryName = `${reversed}.list.dnswl.org`;

  try {
    const res = await runQuery(queryName, 'A', 3800);
    const parsed =
      res && res.ok === false
        ? interpretDnswlResponse({ error: res.error, errorType: res.errorType })
        : interpretDnswlResponse({ dohData: res && res.ok === true ? res.data : res });
    return { supported: true, ...parsed, latencyMs: Date.now() - t0 };
  } catch (err) {
    return { supported: true, ...interpretDnswlResponse({ error: err }), latencyMs: Date.now() - t0 };
  }
}

const MAILSPIKE_WL_CODES = {
  '127.0.0.17': { level: 1, grade: 'H2', label: 'Good Reputation (H2)', trust: 'medium' },
  '127.0.0.18': { level: 2, grade: 'H3', label: 'Very Good Reputation (H3)', trust: 'high' },
  '127.0.0.19': { level: 3, grade: 'H4', label: 'Excellent Reputation (H4)', trust: 'high' },
  '127.0.0.20': { level: 4, grade: 'H5', label: 'Highest Trust Reputation (H5)', trust: 'high' },
};

/**
 * Pure parser for official Mailspike Whitelist (`wl.mailspike.net`) return codes.
 * Only H2–H5 (`127.0.0.17`–`127.0.0.20`) qualify as whitelisted positive reputation.
 */
export function interpretMailspikeWlResponse({ dohData = null, error = null, errorType = null } = {}) {
  const zone = 'wl.mailspike.net';
  if (error || errorType) {
    const isTimeout = errorType === 'timeout' || isTimeoutError(error);
    return {
      zone,
      listed: false,
      status: isTimeout ? 'timeout' : 'query_error',
      rawCode: null,
      grade: null,
      trustLevel: null,
      trustLabel: null,
      trust: null,
      reason: isTimeout ? 'Mailspike WL query timeout' : String(error?.message || error || 'Query failed'),
    };
  }

  const rcode = typeof dohData?.Status === 'number' ? dohData.Status : null;
  if (rcode === 3) {
    return {
      zone,
      listed: false,
      status: 'not_listed',
      rawCode: null,
      grade: null,
      trustLevel: null,
      trustLabel: null,
      trust: null,
      reason: 'NXDOMAIN',
    };
  }
  if (rcode !== 0) {
    return {
      zone,
      listed: false,
      status: 'query_error',
      rawCode: null,
      grade: null,
      trustLevel: null,
      trustLabel: null,
      trust: null,
      reason: RCODE_NAMES[rcode] || `RCODE_${rcode}`,
    };
  }

  const aRecords = (dohData?.Answer || []).filter((a) => a.type === 1 && isIPv4(a.data)).map((a) => a.data.trim());
  if (aRecords.length === 0) {
    return {
      zone,
      listed: false,
      status: 'not_listed',
      rawCode: null,
      grade: null,
      trustLevel: null,
      trustLabel: null,
      trust: null,
      reason: 'NODATA',
    };
  }

  const rawCode = aRecords[0];
  if (isQueryBlockedCode(rawCode)) {
    return {
      zone,
      listed: false,
      status: 'query_error',
      rawCode,
      grade: null,
      trustLevel: null,
      trustLabel: null,
      trust: null,
      reason: `Mailspike WL query refused / rate-limited (${rawCode})`,
    };
  }

  const mapped = MAILSPIKE_WL_CODES[rawCode];
  if (mapped) {
    return {
      zone,
      listed: true,
      status: 'whitelisted',
      rawCode,
      grade: mapped.grade,
      trustLevel: mapped.level,
      trustLabel: mapped.label,
      trust: mapped.trust,
      reason: `${mapped.label} (${rawCode})`,
    };
  }

  if (rawCode === '127.0.0.15' || rawCode === '127.0.0.16') {
    return {
      zone,
      listed: false,
      status: 'not_listed',
      rawCode,
      grade: rawCode === '127.0.0.16' ? 'H1' : 'H0',
      trustLevel: 0,
      trustLabel: 'Neutral Baseline',
      trust: null,
      reason: `Neutral reputation (${rawCode})`,
    };
  }

  return {
    zone,
    listed: false,
    status: 'unknown_code',
    rawCode,
    grade: null,
    trustLevel: null,
    trustLabel: null,
    trust: null,
    reason: `Unknown Mailspike WL code ${rawCode}`,
  };
}

export async function checkMailspikeWl(ip, { queryFn = null } = {}) {
  if (!isIPv4(ip)) {
    return {
      zone: 'wl.mailspike.net',
      supported: false,
      listed: false,
      status: 'skipped',
      rawCode: null,
      grade: null,
      trustLevel: null,
      trustLabel: null,
      trust: null,
      reason: 'IPv4 only',
      latencyMs: 0,
    };
  }

  const t0 = Date.now();
  const wlEndpoints = ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve'];
  const runQuery = queryFn || ((qName, qType, ms) => dohQueryDetailed(qName, qType, ms, { endpoints: wlEndpoints }));
  const reversed = ip.split('.').reverse().join('.');
  const queryName = `${reversed}.wl.mailspike.net`;

  try {
    const res = await runQuery(queryName, 'A', 3800);
    const parsed =
      res && res.ok === false
        ? interpretMailspikeWlResponse({ error: res.error, errorType: res.errorType })
        : interpretMailspikeWlResponse({ dohData: res && res.ok === true ? res.data : res });
    return { supported: true, ...parsed, latencyMs: Date.now() - t0 };
  } catch (err) {
    return { supported: true, ...interpretMailspikeWlResponse({ error: err }), latencyMs: Date.now() - t0 };
  }
}
