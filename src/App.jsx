import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Crosshair,
  Download,
  FileCode2,
  Flame,
  Languages,
  Layers,
  Loader2,
  Lock,
  Moon,
  Radio,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { useI18n } from './i18n/index.jsx';
import OverviewTab from './components/OverviewTab.jsx';
import LeakTab from './components/LeakTab.jsx';
import WebRtcLeakTab from './components/WebRtcLeakTab.jsx';
import DnsLeakTab from './components/DnsLeakTab.jsx';
import ProxyTypeTab from './components/ProxyTypeTab.jsx';
import AbuseAttackTab from './components/AbuseAttackTab.jsx';
import BatchHistoryTab from './components/BatchHistoryTab.jsx';
import PrivacyModal from './components/PrivacyModal.jsx';
import {
  runDnsLeakTest,
  runDualStackLeakTest,
  runFingerprintCheck,
  runLatencyRadar,
  runTimezoneLocaleTest,
  runWebRtcLeakTest,
} from './utils/leaks.js';
import { exportReportAsJson, exportReportAsMarkdown } from './utils/export.js';

// Only a theme preference is persisted in the browser. No keys, no history, no identifiers.
const THEME_KEY = 'ip_sentinel_theme';

function initialTheme() {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // storage unavailable
  }
  return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

export default function App() {
  const { lang, setLang, languages, t, getIpTypeLabel } = useI18n();
  const [theme, setTheme] = useState(initialTheme);
  const [activeTab, setActiveTab] = useState('overview');
  const [queryInput, setQueryInput] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [report, setReport] = useState(null);
  const [selfInfo, setSelfInfo] = useState(null);
  const [selfGeo, setSelfGeo] = useState(null);
  const [clockSkewMs, setClockSkewMs] = useState(null);
  const [showPrivacy, setShowPrivacy] = useState(false);

  // Session history is memory-only (cleared on refresh)
  const [history, setHistory] = useState([]);

  const [leakState, setLeakState] = useState({
    running: false,
    webrtc: null,
    dns: null,
    dualStack: null,
    timezone: null,
    headers: null,
    fingerprint: null,
    completedAt: null,
  });

  const [radarState, setRadarState] = useState({ running: false, items: [] });
  const [webrtcRunning, setWebrtcRunning] = useState(false);
  const [dnsRunning, setDnsRunning] = useState(false);

  const leakInitializedRef = useRef(false);
  const bootstrappedRef = useRef(false);
  const prevLangRef = useRef(lang);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // storage unavailable
    }
  }, [theme]);

  const pushHistory = useCallback(
    (rep) => {
      if (!rep || rep.isSpecial) return;
      setHistory((prev) => {
        const entry = {
          ip: rep.ip,
          flag: rep.geo?.flagEmoji || '🌐',
          location: [rep.geo?.country, rep.geo?.city].filter(Boolean).join(' · ') || t('unknown'),
          typeLabel: getIpTypeLabel(rep.ipType),
          score: rep.purity?.score ?? 0,
          ts: Date.now(),
        };
        return [entry, ...prev.filter((item) => item.ip !== rep.ip)].slice(0, 25);
      });
    },
    [getIpTypeLabel, t]
  );

  const executeRadar = useCallback(
    async (activeLang = lang) => {
      setRadarState((prev) => ({ ...prev, running: true }));
      const items = await runLatencyRadar(activeLang);
      setRadarState({ running: false, items });
    },
    [lang]
  );

  const executeLeakSuite = useCallback(
    async (expectedIp, expectedGeo, headerInspection, skewMs, activeLang = lang) => {
      setLeakState((prev) => ({
        ...prev,
        running: true,
        headers: headerInspection || prev.headers,
        fingerprint: runFingerprintCheck(activeLang),
        timezone: expectedGeo ? runTimezoneLocaleTest(expectedGeo, skewMs, activeLang) : prev.timezone,
      }));

      const [webrtcRes, dnsRes, dualRes] = await Promise.all([
        runWebRtcLeakTest(expectedIp, activeLang),
        runDnsLeakTest(expectedGeo?.countryCode, expectedIp, activeLang),
        runDualStackLeakTest(activeLang),
      ]);

      setLeakState((prev) => ({
        ...prev,
        running: false,
        webrtc: webrtcRes,
        dns: dnsRes,
        dualStack: dualRes,
        timezone: expectedGeo ? runTimezoneLocaleTest(expectedGeo, skewMs, activeLang) : prev.timezone,
        headers: headerInspection || prev.headers,
        fingerprint: runFingerprintCheck(activeLang),
        completedAt: new Date().toISOString(),
      }));
    },
    [lang]
  );

  const rerunWebRtcOnly = useCallback(async () => {
    setWebrtcRunning(true);
    try {
      const [selfRes, dualRes] = await Promise.all([
        fetch(`/api/self?lang=${encodeURIComponent(lang)}`).then((r) => r.json()).catch(() => null),
        runDualStackLeakTest(lang),
      ]);
      const latestSelfIp = selfRes?.ip || selfInfo?.ip || dualRes?.ipv4 || report?.ip || '';
      if (selfRes?.ok) setSelfInfo(selfRes);
      const webrtcRes = await runWebRtcLeakTest(latestSelfIp, lang);
      setLeakState((prev) => ({
        ...prev,
        webrtc: webrtcRes,
        dualStack: dualRes || prev.dualStack,
        headers: selfRes?.headerInspection || prev.headers,
        completedAt: new Date().toISOString(),
      }));
    } finally {
      setWebrtcRunning(false);
    }
  }, [lang, report?.ip, selfInfo?.ip]);

  const rerunDnsOnly = useCallback(
    async (probeCount = 6) => {
      setDnsRunning(true);
      try {
        const [selfRes, dualRes] = await Promise.all([
          fetch(`/api/self?lang=${encodeURIComponent(lang)}`).then((r) => r.json()).catch(() => null),
          runDualStackLeakTest(lang),
        ]);
        const latestSelfIp = selfRes?.ip || selfInfo?.ip || dualRes?.ipv4 || report?.ip || '';
        if (selfRes?.ok) setSelfInfo(selfRes);
        const expectedCc = selfGeo?.countryCode || dualRes?.v4Geo?.countryCode || report?.geo?.countryCode || null;
        const dnsRes = await runDnsLeakTest(expectedCc, latestSelfIp, lang, probeCount);
        setLeakState((prev) => ({
          ...prev,
          dns: dnsRes,
          dualStack: dualRes || prev.dualStack,
          completedAt: new Date().toISOString(),
        }));
      } finally {
        setDnsRunning(false);
      }
    },
    [lang, report?.geo?.countryCode, report?.ip, selfGeo?.countryCode, selfInfo?.ip]
  );

  const analyzeIp = useCallback(
    async (target = '', fresh = false, activeLang = lang) => {
      setLoading(true);
      setError(null);
      try {
        const params = new URLSearchParams();
        if (target) params.set('target', target);
        if (fresh) params.set('fresh', '1');
        params.set('lang', activeLang);
        const res = await fetch(`/api/analyze?${params.toString()}`);
        const data = await res.json();
        if (!res.ok || !data.ok) {
          throw new Error(data.error || `HTTP ${res.status}`);
        }
        setReport(data.report);
        setQueryInput(data.report.ip);
        pushHistory(data.report);
        return data.report;
      } catch (err) {
        setError(err.message);
        return null;
      } finally {
        setLoading(false);
      }
    },
    [lang, pushHistory]
  );

  // Initial load: own IP + headers + clock skew, then leak suite (radar stays opt-in)
  useEffect(() => {
    if (bootstrappedRef.current) return;
    bootstrappedRef.current = true;
    async function bootstrap() {
      try {
        const t0 = Date.now();
        const selfRes = await fetch(`/api/self?lang=${encodeURIComponent(lang)}`).then((r) => r.json());
        const t1 = Date.now();
        let computedSkew = null;
        if (selfRes.ok) {
          if (typeof selfRes.serverTimeMs === 'number') {
            computedSkew = Math.round(t1 - (selfRes.serverTimeMs + (t1 - t0) / 2));
            setClockSkewMs(computedSkew);
          }
          setSelfInfo(selfRes);
          setLeakState((prev) => ({ ...prev, headers: selfRes.headerInspection }));
        }
        const initialReport = await analyzeIp(selfRes?.ip || '', false, lang);
        if (initialReport) {
          setSelfGeo(initialReport.geo);
          if (!leakInitializedRef.current) {
            leakInitializedRef.current = true;
            executeLeakSuite(initialReport.ip, initialReport.geo, selfRes?.headerInspection, computedSkew, lang);
          }
        }
      } catch (err) {
        setError(err.message);
        setLoading(false);
      }
    }
    bootstrap();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Re-localise report and diagnostics when the language changes
  useEffect(() => {
    if (prevLangRef.current === lang) return;
    prevLangRef.current = lang;
    if (report?.ip) analyzeIp(report.ip, false, lang);
    fetch(`/api/self?lang=${encodeURIComponent(lang)}`)
      .then((r) => r.json())
      .then((selfRes) => {
        if (!selfRes.ok) return;
        setSelfInfo(selfRes);
        executeLeakSuite(selfRes.ip || report?.ip, selfGeo || report?.geo, selfRes.headerInspection, clockSkewMs, lang);
        if (radarState.items.length) executeRadar(lang);
      })
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang]);

  const goOverview = () => {
    if (activeTab === 'batch') setActiveTab('overview');
  };

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    analyzeIp(queryInput.trim(), false);
    goOverview();
  };

  const leakBadgeCount = [
    leakState.webrtc?.status === 'leak',
    leakState.dns?.status === 'leak',
    leakState.dualStack?.status === 'leak',
    leakState.timezone?.status === 'leak',
    leakState.headers?.anonymityLevel === 'transparent',
  ].filter(Boolean).length;

  const isViewingSelf = Boolean(report && selfInfo?.ip && report.ip === selfInfo.ip);

  const scoreBadge = (score) => (score >= 85 ? 'badge-ok' : score >= 55 ? 'badge-warn' : 'badge-danger');

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={19} />
          </div>
          <div style={{ minWidth: 0 }}>
            <div className="brand-title">
              IP Sentinel
              <span className="tab-badge badge-info">v3.9</span>
            </div>
            <div className="brand-sub">{t('brandSub')}</div>
          </div>
        </div>

        <div className="topbar-actions">
          <label className="select-wrap" title={t('langLabel')}>
            <Languages size={14} className="select-icon-left" />
            <select className="select" value={lang} onChange={(e) => setLang(e.target.value)} aria-label={t('langLabel')}>
              {languages.map((item) => (
                <option key={item.code} value={item.code}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>

          <button
            type="button"
            className="icon-btn"
            disabled={!report}
            onClick={() => report && exportReportAsMarkdown(report, leakState)}
            title={`${t('exportReport')} (.md)`}
            aria-label={`${t('exportReport')} (.md)`}
          >
            <Download size={17} />
          </button>
          <button
            type="button"
            className="icon-btn"
            disabled={!report}
            onClick={() => report && exportReportAsJson(report, leakState)}
            title={`${t('exportReport')} (.json)`}
            aria-label={`${t('exportReport')} (.json)`}
          >
            <FileCode2 size={17} />
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={() => setShowPrivacy(true)}
            title={t('privacyLink')}
            aria-label={t('privacyLink')}
          >
            <ShieldCheck size={17} />
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={() => setTheme((cur) => (cur === 'dark' ? 'light' : 'dark'))}
            title={t('themeToggle')}
            aria-label={t('themeToggle')}
          >
            {theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}
          </button>
        </div>
      </header>

      <section className="search-section">
        <form className="omnibar" onSubmit={handleSearchSubmit}>
          <div className="omnibar-field">
            <Search size={17} />
            <input
              type="text"
              className="search-input"
              placeholder={t('searchPlaceholder')}
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              maxLength={253}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
            />
          </div>
          <button
            type="button"
            className="icon-btn"
            disabled={loading}
            onClick={() => {
              analyzeIp(selfInfo?.ip || '', true);
              goOverview();
            }}
            title={t('btnMyIp')}
            aria-label={t('btnMyIp')}
          >
            <Crosshair size={17} />
          </button>
          <button
            type="button"
            className="icon-btn"
            disabled={loading || !report}
            onClick={() => report && analyzeIp(report.ip, true)}
            title={t('btnRefresh')}
            aria-label={t('btnRefresh')}
          >
            <RefreshCw size={17} />
          </button>
          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading ? <Loader2 size={16} className="spinner" /> : <Search size={16} />}
            {t('btnDetect')}
          </button>
        </form>
      </section>

      <nav className="nav-tabs" aria-label="Navigation">
        <button type="button" className={`nav-tab ${activeTab === 'overview' ? 'active' : ''}`} onClick={() => setActiveTab('overview')}>
          <Activity size={15} />
          {t('tabOverview')}
          {report && <span className={`tab-badge ${scoreBadge(report.purity.score)}`}>{t('scoreUnit', { score: report.purity.score })}</span>}
        </button>

        <button type="button" className={`nav-tab ${activeTab === 'webrtc' ? 'active' : ''}`} onClick={() => setActiveTab('webrtc')}>
          <Radio size={15} />
          {t('tabWebrtc')}
          {webrtcRunning || leakState.running ? (
            <span className="tab-badge badge-info">{t('badgeProbing')}</span>
          ) : leakState.webrtc?.status === 'leak' ? (
            <span className="tab-badge badge-danger">{t('statusLeak')}</span>
          ) : leakState.webrtc?.status === 'warn' ? (
            <span className="tab-badge badge-warn">{t('statusWarn')}</span>
          ) : leakState.webrtc ? (
            <span className="tab-badge badge-ok">{t('badgeSafe')}</span>
          ) : null}
        </button>

        <button type="button" className={`nav-tab ${activeTab === 'dns' ? 'active' : ''}`} onClick={() => setActiveTab('dns')}>
          <Server size={15} />
          {t('tabDns')}
          {dnsRunning || leakState.running ? (
            <span className="tab-badge badge-info">{t('badgeProbing')}</span>
          ) : leakState.dns?.status === 'leak' ? (
            <span className="tab-badge badge-danger">{t('statusLeak')}</span>
          ) : leakState.dns?.status === 'warn' ? (
            <span className="tab-badge badge-warn">{t('statusWarn')}</span>
          ) : leakState.dns ? (
            <span className="tab-badge badge-ok">{leakState.dns.resolvers?.length || 0} DNS</span>
          ) : null}
        </button>

        <button type="button" className={`nav-tab ${activeTab === 'leaks' ? 'active' : ''}`} onClick={() => setActiveTab('leaks')}>
          <ShieldAlert size={15} />
          {t('tabLeaks')}
          {leakState.running ? (
            <span className="tab-badge badge-info">{t('badgeProbing')}</span>
          ) : leakBadgeCount > 0 ? (
            <span className="tab-badge badge-danger">{t('badgeLeaksCount', { count: leakBadgeCount })}</span>
          ) : leakState.completedAt ? (
            <span className="tab-badge badge-ok">{t('badgeSafe')}</span>
          ) : null}
        </button>

        <button type="button" className={`nav-tab ${activeTab === 'proxy' ? 'active' : ''}`} onClick={() => setActiveTab('proxy')}>
          <Lock size={15} />
          {t('tabProxy')}
          {report?.anonymity?.isAnonymous && <span className="tab-badge badge-danger">{report.anonymity.proxyType}</span>}
        </button>

        <button type="button" className={`nav-tab ${activeTab === 'abuse' ? 'active' : ''}`} onClick={() => setActiveTab('abuse')}>
          <Flame size={15} />
          {t('tabAbuse')}
          {report && (
            <span
              className={`tab-badge ${
                report.abuse.isAttackSource || report.dnsbl.listedCount > 0
                  ? 'badge-danger'
                  : (report.subnetContamination?.pollutedNeighbors || 0) >= 3
                    ? 'badge-warn'
                    : 'badge-ok'
              }`}
            >
              {report.dnsbl.listedCount}/{report.dnsbl.totalChecked}
            </span>
          )}
        </button>

        <button type="button" className={`nav-tab ${activeTab === 'batch' ? 'active' : ''}`} onClick={() => setActiveTab('batch')}>
          <Layers size={15} />
          {t('tabBatch')}
          {history.length > 0 && <span className="tab-badge badge-neutral">{history.length}</span>}
        </button>
      </nav>

      {error && (
        <div className="alert-box alert-danger" style={{ marginTop: 18 }}>
          <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>{t('errorPrefix')}</strong>
            {error}
          </div>
        </div>
      )}

      {loading && !report && !['leaks', 'webrtc', 'dns', 'batch'].includes(activeTab) && (
        <div className="panel skeleton-banner" style={{ marginTop: 18 }}>
          <Loader2 size={30} className="spinner" color="var(--accent)" />
          <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--text)' }}>{t('loadingTitle')}</div>
          <div style={{ fontSize: 12.5, color: 'var(--text-3)' }}>{t('loadingSub')}</div>
        </div>
      )}

      {activeTab === 'overview' && report && (
        <OverviewTab
          report={report}
          theme={theme}
          onSelectIp={(ip) => {
            setQueryInput(ip);
            analyzeIp(ip, false);
          }}
        />
      )}

      {activeTab === 'webrtc' && (
        <WebRtcLeakTab
          webrtc={leakState.webrtc}
          dualStack={leakState.dualStack}
          selfIp={selfInfo?.ip || leakState.dualStack?.ipv4 || report?.ip}
          selfGeo={selfGeo || report?.geo}
          running={webrtcRunning || leakState.running}
          onRerun={rerunWebRtcOnly}
          onSelectIp={(ip) => {
            setQueryInput(ip);
            setActiveTab('overview');
            analyzeIp(ip, false);
          }}
        />
      )}

      {activeTab === 'dns' && (
        <DnsLeakTab
          dns={leakState.dns}
          dualStack={leakState.dualStack}
          selfIp={selfInfo?.ip || leakState.dualStack?.ipv4 || report?.ip}
          selfGeo={selfGeo || report?.geo}
          running={dnsRunning || leakState.running}
          onRerun={rerunDnsOnly}
          onSelectIp={(ip) => {
            setQueryInput(ip);
            setActiveTab('overview');
            analyzeIp(ip, false);
          }}
        />
      )}

      {activeTab === 'leaks' && (
        <LeakTab
          leakState={leakState}
          radarState={radarState}
          selfIp={selfInfo?.ip}
          isViewingSelf={isViewingSelf}
          onOpenWebRtc={() => setActiveTab('webrtc')}
          onOpenDns={() => setActiveTab('dns')}
          onRerun={() =>
            executeLeakSuite(selfInfo?.ip || report?.ip, selfGeo || report?.geo, selfInfo?.headerInspection, clockSkewMs, lang)
          }
          onRerunRadar={() => executeRadar(lang)}
        />
      )}

      {activeTab === 'proxy' && report && <ProxyTypeTab report={report} />}

      {activeTab === 'abuse' && report && (
        <AbuseAttackTab
          report={report}
          onSelectIp={(ip) => {
            setQueryInput(ip);
            setActiveTab('overview');
            analyzeIp(ip, false);
          }}
        />
      )}

      {activeTab === 'batch' && (
        <BatchHistoryTab
          history={history}
          currentIp={report?.ip || selfInfo?.ip || ''}
          onClearHistory={() => setHistory([])}
          onSelectTarget={(ip) => {
            setQueryInput(ip);
            setActiveTab('overview');
            analyzeIp(ip, false);
          }}
        />
      )}

      <footer className="footer">
        <span>
          IP Sentinel v3.9 · {t('footerNote')}
        </span>
        <button type="button" onClick={() => setShowPrivacy(true)}>
          {t('privacyLink')}
        </button>
      </footer>

      {showPrivacy && <PrivacyModal onClose={() => setShowPrivacy(false)} />}
    </div>
  );
}
