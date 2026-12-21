import { analyzeTarget, checkSpecialIp } from '../server/services/analyzer.js';
import { areExtendedFeedsWarm, warmExtendedFeeds } from '../server/services/feeds.js';
import { bt, normalizeLang } from '../server/services/i18n.js';
import { isIP } from '../server/services/ipUtils.js';
import { fetchIpApi } from '../server/services/providers.js';

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https://server.arcgisonline.com",
  "font-src 'self' data:",
  [
    "connect-src 'self'",
    'https://api4.ipify.org',
    'https://api6.ipify.org',
    'https://1.1.1.1',
    'https://edns.ip-api.com',
    'https://*.edns.ip-api.com',
    'http://*.edns.ip-api.com',
    'https://www.google.com',
    'https://github.com',
    'https://chatgpt.com',
    'https://claude.ai',
    'https://www.youtube.com',
    'https://captive.apple.com',
    'https://www.baidu.com',
  ].join(' '),
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const BASE_SECURITY_HEADERS = {
  'Content-Security-Policy': CSP,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'geolocation=(), microphone=(), camera=(), payment=(), usb=(), interest-cohort=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...BASE_SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function cleanTarget(value) {
  return String(value || '').trim().slice(0, 253);
}

function publicError(err) {
  const msg = String(err?.message || '');
  if (/^(Invalid IP|DNS resolution failed|Please enter|Failed to detect|Provide at least)/.test(msg)) return msg;
  return 'Analysis failed. Please try again later.';
}

/**
 * Cloudflare-edge-aware HTTP Proxy Header inspection:
 * Ignores Cloudflare's own standard reverse-proxy headers (cf-connecting-ip, single-hop x-forwarded-for),
 * while accurately detecting upstream proxy chains (multi-hop x-forwarded-for, via, forwarded, client-ip, etc.).
 */
function inspectProxyHeadersCf(request, lang = 'zh-CN') {
  const cfIp = (request.headers.get('cf-connecting-ip') || '').trim();
  const detected = [];

  const checkNames = [
    'via',
    'forwarded',
    'client-ip',
    'x-client-ip',
    'proxy-connection',
    'x-proxy-id',
    'x-originating-ip',
  ];

  for (const name of checkNames) {
    const val = request.headers.get(name);
    if (val) {
      detected.push({
        header: name,
        value: val.slice(0, 200),
        severity: ['via', 'forwarded', 'client-ip', 'x-originating-ip'].includes(name) ? 'leak' : 'info',
      });
    }
  }

  // Only flag X-Forwarded-For if it contains additional hops beyond Cloudflare's own edge IP
  const xff = (request.headers.get('x-forwarded-for') || '').trim();
  if (xff) {
    const hops = xff.split(',').map((s) => s.trim()).filter(Boolean);
    const hasExtraHops = hops.length > 1 || (cfIp && hops[0] && hops[0].toLowerCase() !== cfIp.toLowerCase());
    if (hasExtraHops) {
      detected.push({
        header: 'x-forwarded-for',
        value: xff.slice(0, 200),
        severity: 'leak',
      });
    }
  }

  let anonymityLevel = 'elite';
  let anonymityLabel = bt(lang, 'hdr_elite');
  const hasRealIpLeak = detected.some((d) => ['x-forwarded-for', 'client-ip', 'x-originating-ip'].includes(d.header));
  const hasProxyTrace = detected.some((d) => ['via', 'forwarded', 'proxy-connection', 'x-proxy-id'].includes(d.header));

  if (hasRealIpLeak) {
    anonymityLevel = 'transparent';
    anonymityLabel = bt(lang, 'hdr_trans');
  } else if (hasProxyTrace) {
    anonymityLevel = 'anonymous';
    anonymityLabel = bt(lang, 'hdr_anon');
  }

  return {
    anonymityLevel,
    anonymityLabel,
    detectedHeaders: detected,
    acceptLanguage: (request.headers.get('accept-language') || '').slice(0, 120),
  };
}

async function probeHttpEndpoint(url, port, service) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(3000),
      headers: { 'User-Agent': 'IP-Sentinel/3.0' },
    });
    return {
      port,
      service,
      open: true,
      status: res.status,
      server: res.headers.get('server') || null,
      latencyMs: Date.now() - t0,
      error: null,
    };
  } catch (err) {
    return {
      port,
      service,
      open: false,
      status: null,
      server: null,
      latencyMs: Date.now() - t0,
      error: err.name === 'TimeoutError' ? 'timeout' : 'unreachable',
    };
  }
}

async function handleApi(request, env, ctx) {
  const url = new URL(request.url);
  const { pathname, searchParams } = url;
  const lang = normalizeLang(searchParams.get('lang') || request.headers.get('x-lang'));

  if (pathname === '/api/health') {
    return jsonResponse({ ok: true });
  }

  if (pathname === '/api/self') {
    const ip = (request.headers.get('cf-connecting-ip') || '').trim() || null;
    // Pre-warm Wave 2 extended databases using /api/self's own fresh 50-subrequest Worker quota (zero added latency)
    if (!areExtendedFeedsWarm()) {
      ctx.waitUntil(warmExtendedFeeds());
    }
    return jsonResponse({
      ok: true,
      ip,
      resolvedViaReflector: false,
      serverTimeMs: Date.now(),
      headerInspection: inspectProxyHeadersCf(request, lang),
    });
  }

  if (pathname === '/api/dns-lookup') {
    const ip = cleanTarget(searchParams.get('ip'));
    if (!isIP(ip)) {
      return jsonResponse({ ok: false, error: 'Invalid IP' }, 400);
    }

    const cache = caches.default;
    const cacheKey = new Request(`https://ip-sentinel-cache.local/dns-lookup?ip=${encodeURIComponent(ip)}&lang=${encodeURIComponent(lang)}`);
    const cached = await cache.match(cacheKey);
    if (cached) {
      const data = await cached.json();
      return jsonResponse(data);
    }

    const info = await fetchIpApi(ip, lang);
    if (!info.ok || !info.data) {
      return jsonResponse({ ok: false, ip, error: 'Lookup failed' });
    }
    const body = {
      ok: true,
      ip,
      country: info.data.country,
      countryCode: info.data.countryCode,
      city: info.data.city,
      isp: info.data.isp,
      org: info.data.org,
      as: info.data.as,
    };

    ctx.waitUntil(
      cache.put(
        cacheKey,
        new Response(JSON.stringify(body), {
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=600' },
        })
      )
    );
    return jsonResponse(body);
  }

  if (pathname === '/api/analyze') {
    let target = cleanTarget(searchParams.get('target'));
    const fresh = searchParams.get('fresh') === '1' || searchParams.get('fresh') === 'true';

    if (!target) {
      target = (request.headers.get('cf-connecting-ip') || '').trim();
      if (!target) {
        return jsonResponse({ ok: false, error: 'Failed to detect public IP' }, 400);
      }
    }

    const cache = caches.default;
    const cacheKey = new Request(
      `https://ip-sentinel-cache.local/analyze-v40b?target=${encodeURIComponent(target.toLowerCase())}&lang=${encodeURIComponent(lang)}`
    );

    if (!fresh) {
      const cached = await cache.match(cacheKey);
      if (cached) {
        const payload = await cached.json();
        if (payload?.report) payload.report.cached = true;
        return jsonResponse(payload);
      }
    }

    try {
      const report = await analyzeTarget(target, {
        fresh,
        lang,
        env,
        isEdge: true,
        skipDnsblTxt: true,
      });
      const payload = { ok: true, report };
      ctx.waitUntil(
        cache.put(
          cacheKey,
          new Response(JSON.stringify(payload), {
            headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=180' },
          })
        )
      );
      return jsonResponse(payload);
    } catch (err) {
      return jsonResponse({ ok: false, error: publicError(err) }, 400);
    }
  }

  if (pathname === '/api/probe') {
    if (env.ENABLE_PROBE === '0') {
      return jsonResponse({ ok: false, error: 'Probe is disabled on this server.' }, 404);
    }
    const ip = cleanTarget(searchParams.get('ip'));
    const host = cleanTarget(searchParams.get('host'));
    if (!isIP(ip) || checkSpecialIp(ip).special) {
      return jsonResponse({ ok: false, error: 'Only valid public IP addresses can be probed.' }, 400);
    }
    if (host && !/^[a-zA-Z0-9.-]{1,253}$/.test(host)) {
      return jsonResponse({ ok: false, error: 'Invalid host.' }, 400);
    }

    const targetHost = host || (ip.includes(':') ? `[${ip}]` : ip);
    const [p80, p443] = await Promise.all([
      probeHttpEndpoint(`http://${targetHost}/`, 80, 'HTTP (80)'),
      probeHttpEndpoint(`https://${targetHost}/`, 443, 'HTTPS (443)'),
    ]);

    return jsonResponse({
      ok: true,
      ip,
      probedAt: new Date().toISOString(),
      tcp: [p80, p443],
      tls: p443.open
        ? {
            ok: true,
            protocol: 'HTTPS / TLS',
            cipher: p443.server ? `Server: ${p443.server}` : `HTTP ${p443.status}`,
            subjectCn: host || ip,
            issuer: 'Verified by Cloudflare Edge TLS',
            validFrom: '-',
            validTo: '-',
          }
        : { ok: false, error: p443.error || 'unreachable' },
    });
  }

  return jsonResponse({ ok: false, error: 'Not found' }, 404);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return handleApi(request, env, ctx);
    }
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response('Not found', { status: 404 });
  },
};
