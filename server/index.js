import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { analyzeTarget, checkSpecialIp } from './services/analyzer.js';
import { getLiveAttackerSample, warmThreatFeeds } from './services/feeds.js';
import { bt, normalizeLang } from './services/i18n.js';
import { detectServerPublicIp, fetchIpApi } from './services/providers.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const distDir = path.resolve(__dirname, '..', 'dist');

const PORT = Number(process.env.PORT) || 3780;
// Bind to loopback by default. Set HOST=0.0.0.0 explicitly (e.g. in Docker) to expose the service.
const HOST = process.env.HOST || '127.0.0.1';
const ENABLE_PROBE = process.env.ENABLE_PROBE !== '0';
const TRUST_PROXY_RAW = String(process.env.TRUST_PROXY || '').trim();

const app = express();
app.disable('x-powered-by');
app.disable('etag');

// Only trust X-Forwarded-* when the operator explicitly says a reverse proxy sits in front.
// Accepts a hop count ("1") or an Express trust-proxy expression ("loopback", "10.0.0.0/8").
if (TRUST_PROXY_RAW) {
  app.set('trust proxy', /^\d+$/.test(TRUST_PROXY_RAW) ? Number(TRUST_PROXY_RAW) : TRUST_PROXY_RAW);
}

// Strict allow-list CSP: the page may only talk to the hosts the leak diagnostics genuinely need.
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

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=(), usb=(), interest-cohort=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (req.secure) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store');
  }
  next();
});

app.use(express.json({ limit: '16kb' }));

/**
 * Minimal in-memory fixed-window rate limiter (per client IP). Nothing is persisted or logged.
 */
function rateLimit({ windowMs, max }) {
  const hits = new Map();
  const sweeper = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of hits) {
      if (entry.reset <= now) hits.delete(key);
    }
  }, Math.max(windowMs, 30_000));
  sweeper.unref();

  return (req, res, next) => {
    const key = req.ip || 'unknown';
    const now = Date.now();
    let entry = hits.get(key);
    if (!entry || entry.reset <= now) {
      entry = { count: 0, reset: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    res.setHeader('RateLimit-Limit', String(max));
    res.setHeader('RateLimit-Remaining', String(Math.max(0, max - entry.count)));
    if (entry.count > max) {
      res.setHeader('Retry-After', String(Math.ceil((entry.reset - now) / 1000)));
      return res.status(429).json({ ok: false, error: 'Too many requests, please slow down.' });
    }
    return next();
  };
}

const limitSelf = rateLimit({ windowMs: 60_000, max: 60 });
const limitAnalyze = rateLimit({ windowMs: 60_000, max: 40 });
const limitBatch = rateLimit({ windowMs: 60_000, max: 5 });
const limitProbe = rateLimit({ windowMs: 60_000, max: 10 });
const limitLookup = rateLimit({ windowMs: 60_000, max: 90 });
const limitSample = rateLimit({ windowMs: 60_000, max: 20 });

// Warm threat feeds asynchronously on startup (outbound only)
warmThreatFeeds();

const PROXY_HEADER_NAMES = [
  'x-forwarded-for',
  'x-real-ip',
  'forwarded',
  'via',
  'client-ip',
  'x-client-ip',
  'true-client-ip',
  'cf-connecting-ip',
  'proxy-connection',
  'x-proxy-id',
  'x-originating-ip',
  'x-forwarded-host',
  'x-forwarded-proto',
];

function clientIp(req) {
  let ip = req.ip || req.socket?.remoteAddress || '';
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function inspectProxyHeaders(req, lang = 'zh-CN') {
  const detected = [];
  for (const name of PROXY_HEADER_NAMES) {
    const val = req.headers[name];
    if (val) {
      detected.push({
        header: name,
        value: Array.isArray(val) ? val.join(', ') : String(val).slice(0, 200),
        severity: ['x-forwarded-for', 'via', 'forwarded', 'client-ip', 'x-originating-ip'].includes(name)
          ? 'leak'
          : 'info',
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
    acceptLanguage: String(req.headers['accept-language'] || '').slice(0, 120),
  };
}

function cleanTarget(value) {
  return String(value || '').trim().slice(0, 253);
}

function publicError(err) {
  // Expose only our own validation messages, never internals of upstream failures.
  const msg = String(err?.message || '');
  if (/^(Invalid IP|DNS resolution failed|Please enter|Failed to detect|Provide at least)/.test(msg)) return msg;
  return 'Analysis failed. Please try again later.';
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

app.get('/api/self', limitSelf, async (req, res) => {
  try {
    const lang = normalizeLang(req.query.lang || req.headers['x-lang']);
    const socketIp = clientIp(req);
    const isLocal = !socketIp || checkSpecialIp(socketIp).special;
    const publicIp = isLocal ? await detectServerPublicIp() : socketIp;

    res.json({
      ok: true,
      ip: publicIp || socketIp || null,
      resolvedViaReflector: Boolean(isLocal && publicIp),
      serverTimeMs: Date.now(),
      headerInspection: inspectProxyHeaders(req, lang),
    });
  } catch {
    res.status(500).json({ ok: false, error: 'Unable to determine client IP.' });
  }
});

app.get('/api/analyze', limitAnalyze, async (req, res) => {
  try {
    const lang = normalizeLang(req.query.lang || req.headers['x-lang']);
    let target = cleanTarget(req.query.target);
    const fresh = req.query.fresh === '1' || req.query.fresh === 'true';

    if (!target) {
      const socketIp = clientIp(req);
      const isLocal = !socketIp || checkSpecialIp(socketIp).special;
      target = isLocal ? await detectServerPublicIp() : socketIp;
      if (!target) {
        return res.status(400).json({ ok: false, error: 'Failed to detect public IP' });
      }
    }

    const report = await analyzeTarget(target, { fresh, lang });
    return res.json({ ok: true, report });
  } catch (err) {
    return res.status(400).json({ ok: false, error: publicError(err) });
  }
});

app.post('/api/batch', limitBatch, async (req, res) => {
  try {
    const lang = normalizeLang(req.query.lang || req.body?.lang || req.headers['x-lang']);
    const rawTargets = Array.isArray(req.body?.targets) ? req.body.targets : [];
    const targets = [...new Set(rawTargets.map(cleanTarget).filter(Boolean))].slice(0, 20);
    if (targets.length === 0) {
      return res.status(400).json({ ok: false, error: 'Provide at least 1 target (max 20)' });
    }

    const results = [];
    const concurrency = 3;
    for (let i = 0; i < targets.length; i += concurrency) {
      const chunk = targets.slice(i, i + concurrency);
      const settled = await Promise.all(
        chunk.map(async (target) => {
          try {
            const report = await analyzeTarget(target, { lang });
            return { target, ok: true, report };
          } catch (err) {
            return { target, ok: false, error: publicError(err) };
          }
        })
      );
      results.push(...settled);
    }

    return res.json({ ok: true, count: results.length, results });
  } catch {
    return res.status(500).json({ ok: false, error: 'Batch analysis failed.' });
  }
});

app.get('/api/sample-threat', limitSample, async (_req, res) => {
  const ip = await getLiveAttackerSample();
  if (!ip) return res.status(503).json({ ok: false, error: 'Threat feeds are still syncing, retry shortly.' });
  return res.json({ ok: true, ip });
});

function probeTcpPort(host, port, timeoutMs = 2600) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const socket = net.createConnection({ host, port });
    let done = false;
    const finish = (open, error = null) => {
      if (done) return;
      done = true;
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve({ port, open, latencyMs: Date.now() - t0, error });
    };
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish(true));
    socket.on('timeout', () => finish(false, 'timeout'));
    socket.on('error', (err) => finish(false, err.code || 'error'));
  });
}

function probeTlsCert(host, servername, port = 443, timeoutMs = 3200) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      resolve({ ...result, latencyMs: Date.now() - t0 });
    };
    try {
      const sock = tls.connect(
        {
          host,
          port,
          servername: servername && !net.isIP(servername) ? servername : undefined,
          rejectUnauthorized: false,
          timeout: timeoutMs,
        },
        () => {
          const cert = sock.getPeerCertificate();
          const protocol = sock.getProtocol();
          const cipher = sock.getCipher()?.name || null;
          sock.end();
          if (cert && Object.keys(cert).length > 0) {
            finish({
              ok: true,
              protocol,
              cipher,
              subjectCn: cert.subject?.CN || null,
              issuer: cert.issuer?.O || cert.issuer?.CN || null,
              validFrom: cert.valid_from || null,
              validTo: cert.valid_to || null,
            });
          } else {
            finish({ ok: false, error: 'no-cert' });
          }
        }
      );
      sock.setTimeout(timeoutMs, () => {
        sock.destroy();
        finish({ ok: false, error: 'timeout' });
      });
      sock.on('error', (err) => {
        sock.destroy();
        finish({ ok: false, error: err.code || 'error' });
      });
    } catch {
      finish({ ok: false, error: 'error' });
    }
  });
}

// Opt-in live TCP/TLS probe. Fixed ports (80/443) only, public IPs only, tightly rate-limited.
app.get('/api/probe', limitProbe, async (req, res) => {
  if (!ENABLE_PROBE) {
    return res.status(404).json({ ok: false, error: 'Probe is disabled on this server.' });
  }
  const ip = cleanTarget(req.query.ip);
  const host = cleanTarget(req.query.host);
  if (!net.isIP(ip) || checkSpecialIp(ip).special) {
    return res.status(400).json({ ok: false, error: 'Only valid public IP addresses can be probed.' });
  }
  if (host && !/^[a-zA-Z0-9.-]{1,253}$/.test(host)) {
    return res.status(400).json({ ok: false, error: 'Invalid host.' });
  }
  try {
    const [p80, p443, tlsInfo] = await Promise.all([
      probeTcpPort(ip, 80, 2500),
      probeTcpPort(ip, 443, 2500),
      probeTlsCert(ip, host || ip, 443, 3200),
    ]);
    return res.json({
      ok: true,
      ip,
      probedAt: new Date().toISOString(),
      tcp: [
        { ...p80, service: 'HTTP (80)' },
        { ...p443, service: 'HTTPS (443)' },
      ],
      tls: tlsInfo,
    });
  } catch {
    return res.status(500).json({ ok: false, error: 'Probe failed.' });
  }
});

// Small in-memory cache so shared resolver IPs do not burn the upstream free-tier quota.
const LOOKUP_TTL_MS = 10 * 60 * 1000;
const lookupCache = new Map();

app.get('/api/dns-lookup', limitLookup, async (req, res) => {
  const ip = cleanTarget(req.query.ip);
  const lang = normalizeLang(req.query.lang || req.headers['x-lang']);
  if (!net.isIP(ip)) {
    return res.status(400).json({ ok: false, error: 'Invalid IP' });
  }

  const cacheKey = `${ip}|${lang}`;
  const hit = lookupCache.get(cacheKey);
  if (hit && Date.now() - hit.ts < LOOKUP_TTL_MS) {
    return res.json(hit.body);
  }

  const info = await fetchIpApi(ip, lang);
  if (!info.ok || !info.data) {
    return res.json({ ok: false, ip, error: 'Lookup failed' });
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
  lookupCache.set(cacheKey, { ts: Date.now(), body });
  if (lookupCache.size > 500) {
    lookupCache.delete(lookupCache.keys().next().value);
  }
  return res.json(body);
});

app.use('/api', (_req, res) => {
  res.status(404).json({ ok: false, error: 'Not found' });
});

// Serve the built frontend (hashed assets are immutable, HTML is never cached)
if (fs.existsSync(distDir)) {
  app.use(
    express.static(distDir, {
      index: false,
      setHeaders(res, filePath) {
        if (filePath.endsWith('.html')) {
          res.setHeader('Cache-Control', 'no-cache');
        } else {
          res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
        }
      },
    })
  );
  app.get('*', (_req, res) => {
    res.setHeader('Cache-Control', 'no-cache');
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

// Never leak stack traces
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  res.status(err?.status === 400 ? 400 : 500).json({ ok: false, error: 'Request failed.' });
});

app.listen(PORT, HOST, () => {
  console.log(`IP Sentinel listening on http://${HOST}:${PORT}`);
});
