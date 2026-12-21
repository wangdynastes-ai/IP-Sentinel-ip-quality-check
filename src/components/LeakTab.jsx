import React from 'react';
import {
  AlertTriangle,
  Clock,
  Fingerprint,
  Gauge,
  Globe2,
  Loader2,
  Network,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';
import { computeStealthScore } from '../utils/leaks.js';

function StatusBadge({ status, t }) {
  if (status === 'leak') return <span className="tab-badge badge-danger">{t('statusLeak')}</span>;
  if (status === 'warn') return <span className="tab-badge badge-warn">{t('statusWarn')}</span>;
  return <span className="tab-badge badge-ok">{t('statusSafe')}</span>;
}

function dotColor(status) {
  if (status === 'leak') return 'var(--crimson)';
  if (status === 'warn') return 'var(--amber)';
  if (status === 'safe') return 'var(--emerald)';
  return 'var(--text-muted)';
}

export default function LeakTab({
  leakState,
  onRerun,
  radarState,
  onRerunRadar,
  selfIp,
  isViewingSelf,
  onOpenWebRtc,
  onOpenDns,
}) {
  const { t } = useI18n();
  const { running, webrtc, dns, dualStack, timezone, headers, fingerprint, completedAt } = leakState;

  const headerStatus = !headers
    ? null
    : headers.anonymityLevel === 'transparent'
      ? 'leak'
      : headers.anonymityLevel === 'anonymous'
        ? 'warn'
        : 'safe';

  const statuses = [webrtc?.status, dns?.status, dualStack?.status, timezone?.status, headerStatus, fingerprint?.status];
  const leakCount = statuses.filter((s) => s === 'leak').length;
  const warnCount = statuses.filter((s) => s === 'warn').length;
  const stealthScore = completedAt ? computeStealthScore(leakState) : null;
  const stealthColor =
    stealthScore === null
      ? 'var(--accent)'
      : stealthScore >= 85
        ? 'var(--emerald)'
        : stealthScore >= 60
          ? 'var(--amber)'
          : 'var(--crimson)';

  const summaryItems = [
    { label: 'WebRTC', status: webrtc?.status },
    { label: 'DNS (5×)', status: dns?.status },
    { label: 'IPv4/IPv6', status: dualStack?.status },
    { label: 'Timezone', status: timezone?.status },
    { label: 'HTTP Headers', status: headerStatus },
    { label: 'Fingerprint', status: fingerprint?.status },
  ];

  return (
    <div className="content-stack">
      {/* Top Action, Stealth Score & At-a-Glance Traffic-Light Summary Strip */}
      <div className="panel">
        <div className="panel-header" style={{ marginBottom: 12 }}>
          <div>
            <h3 className="panel-title">
              {leakCount > 0 ? (
                <ShieldAlert size={19} color="var(--crimson)" />
              ) : (
                <ShieldCheck size={19} color="var(--emerald)" />
              )}
              {t('leakTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 3 }}>
              {t('leakSub')}
              {selfIp ? ` · ${t('leakSelfRef', { ip: selfIp })}` : ''}
              {completedAt ? ` · ${t('leakLastRun', { time: new Date(completedAt).toLocaleTimeString() })}` : ''}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            {stealthScore !== null && (
              <div
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '6px 12px',
                  borderRadius: 10,
                  background: 'var(--bg-elevated)',
                  border: '1px solid var(--border-subtle)',
                }}
              >
                <Gauge size={16} color={stealthColor} />
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{t('stealthScore')}</span>
                <strong className="mono" style={{ fontSize: 15, color: stealthColor }}>
                  {stealthScore} / 100
                </strong>
              </div>
            )}
            <button type="button" className="btn btn-primary" onClick={onRerun} disabled={running}>
              {running ? <Loader2 size={15} className="spinner" /> : <RefreshCw size={15} />}
              {running ? t('leakRunning') : t('leakRerun')}
            </button>
          </div>
        </div>

        {/* 6-Check Traffic Light Strip for instant visual scannability */}
        <div className="leak-summary-strip">
          {summaryItems.map((item) => (
            <div key={item.label} className="leak-pill-dot">
              <span>{item.label}</span>
              <span
                className="status-dot"
                style={{
                  background: dotColor(item.status),
                  boxShadow: item.status ? `0 0 8px ${dotColor(item.status)}` : 'none',
                }}
              />
            </div>
          ))}
        </div>

        {!isViewingSelf && (
          <div className="alert-box alert-info" style={{ marginBottom: 10 }}>
            <Globe2 size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{t('leakViewingOther', { ip: selfIp || '-' })}</span>
          </div>
        )}

        <div className={`alert-box ${leakCount > 0 ? 'alert-danger' : warnCount > 0 ? 'alert-warn' : 'alert-ok'}`}>
          {leakCount > 0 ? (
            <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : warnCount > 0 ? (
            <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : (
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          )}
          <strong>
            {running
              ? t('leakBannerRunning')
              : leakCount > 0
                ? t('leakBannerFound', {
                    leaks: leakCount,
                    warns: warnCount > 0 ? t('leakBannerAndWarns', { warns: warnCount }) : '',
                  })
                : warnCount > 0
                  ? t('leakBannerWarnOnly', { warns: warnCount })
                  : t('leakBannerClean')}
          </strong>
        </div>
      </div>

      {/* 6 Real Leak Cards */}
      <div className="grid-2">
        {/* 1. WebRTC Leak */}
        <div className="leak-card">
          <div className="leak-card-head">
            <h4 className="panel-title">
              <Radio size={17} color="var(--accent)" />
              {t('leakCardWebrtc')}
            </h4>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {webrtc ? <StatusBadge status={webrtc.status} t={t} /> : <span className="tab-badge badge-neutral">{t('badgeProbing')}</span>}
              {onOpenWebRtc && (
                <button type="button" className="pill-btn" onClick={onOpenWebRtc}>
                  {t('openStandalone')}
                </button>
              )}
            </div>
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{webrtc?.label || '...'}</p>
          {webrtc && (
            <>
              <div className="leak-list">
                {webrtc.publicDetails?.length > 0 ? (
                  webrtc.publicDetails.map((d) => (
                    <div key={d.ip} className="leak-row">
                      <div style={{ minWidth: 0 }}>
                        <div className="mono" style={{ fontWeight: 600, color: d.isLeaked ? 'var(--crimson)' : 'var(--text-primary)', overflowWrap: 'anywhere' }}>
                          {d.ip}
                        </div>
                        <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                          {d.version} · {d.country ? `${d.country}${d.city ? ` ${d.city}` : ''}` : t('unknown')}
                          {d.isp ? ` · ${d.isp}` : ''}
                        </div>
                      </div>
                      <span className={`tab-badge ${d.isLeaked ? 'badge-danger' : 'badge-ok'}`}>
                        {d.isLeaked ? t('webrtcLeakedTag', { ver: d.version }) : t('webrtcMatch')}
                      </span>
                    </div>
                  ))
                ) : (
                  <div className="leak-row">
                    <span style={{ color: 'var(--text-muted)' }}>{t('webrtcSrflx')}</span>
                    <span className="tab-badge badge-ok">{t('webrtcNoPublic')}</span>
                  </div>
                )}

                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('webrtcLan')}</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {webrtc.localIps.length ? webrtc.localIps.join(', ') : t('webrtcLanHidden')}
                  </span>
                </div>
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('webrtcMdns')}</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {webrtc.mdnsHosts.length ? t('webrtcMdnsCount', { count: webrtc.mdnsHosts.length }) : '-'}
                  </span>
                </div>
              </div>
              {webrtc.remediation && <div className="remediation-note">{webrtc.remediation}</div>}
            </>
          )}
        </div>

        {/* 2. Multi-Probe 32-Hex DNS Leak */}
        <div className="leak-card">
          <div className="leak-card-head">
            <h4 className="panel-title">
              <Server size={17} color="var(--accent)" />
              {t('leakCardDns')}
            </h4>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {dns ? <StatusBadge status={dns.status} t={t} /> : <span className="tab-badge badge-neutral">{t('badgeProbing')}</span>}
              {onOpenDns && (
                <button type="button" className="pill-btn" onClick={onOpenDns}>
                  {t('openStandalone')}
                </button>
              )}
            </div>
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{dns?.label || '...'}</p>
          {dns && (
            <>
              <div className="leak-list">
                {dns.resolvers.length > 0 ? (
                  dns.resolvers.map((r) => {
                    const mismatch =
                      dns.expectedCountryCode &&
                      r.countryCode &&
                      r.countryCode.toUpperCase() !== dns.expectedCountryCode.toUpperCase();
                    return (
                      <div key={r.ip} className="leak-row">
                        <div>
                          <div className="mono" style={{ fontWeight: 600 }}>
                            {r.ip}{' '}
                            <span style={{ fontSize: 11, color: 'var(--text-muted)', fontWeight: 400 }}>
                              ({t('dnsProbeHit', { hits: r.hits || 1, total: dns.probeCount })})
                            </span>
                          </div>
                          <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                            {r.isp || r.rawGeo || t('unknown')} {r.as ? `(${r.as})` : ''}
                          </div>
                        </div>
                        <span className={`tab-badge ${mismatch ? 'badge-danger' : 'badge-ok'}`}>
                          {r.country ? `${r.country} (${r.countryCode})` : r.rawGeo || '-'}
                        </span>
                      </div>
                    );
                  })
                ) : (
                  <div className="leak-row">
                    <span style={{ color: 'var(--text-muted)' }}>EDNS</span>
                    <span>{t('dnsNoData')}</span>
                  </div>
                )}
              </div>
              {dns.remediation && <div className="remediation-note">{dns.remediation}</div>}
            </>
          )}
        </div>

        {/* 3. Dual-Stack Leak */}
        <div className="leak-card">
          <div className="leak-card-head">
            <h4 className="panel-title">
              <Network size={17} color="var(--accent)" />
              {t('leakCardDual')}
            </h4>
            {dualStack ? <StatusBadge status={dualStack.status} t={t} /> : <span className="tab-badge badge-neutral">{t('badgeProbing')}</span>}
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{dualStack?.label || '...'}</p>
          {dualStack && (
            <>
              <div className="leak-list">
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('dualV4')}</span>
                  <span className="mono" style={{ fontWeight: 600 }}>
                    {dualStack.ipv4 || t('dualDisconnected')}
                    {dualStack.v4Geo?.countryCode ? ` · ${dualStack.v4Geo.country} (${dualStack.v4Geo.countryCode})` : ''}
                  </span>
                </div>
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('dualV6')}</span>
                  <span className="mono" style={{ fontWeight: 600, overflowWrap: 'anywhere' }}>
                    {dualStack.ipv6 || t('dualNoV6')}
                    {dualStack.v6Geo?.countryCode ? ` · ${dualStack.v6Geo.country} (${dualStack.v6Geo.countryCode})` : ''}
                  </span>
                </div>
                {dualStack.cfTrace && (
                  <div className="leak-row">
                    <span style={{ color: 'var(--text-muted)' }}>{t('dualCfEdge')}</span>
                    <span className="mono" style={{ fontSize: 12 }}>
                      {dualStack.cfTrace.ip} · PoP {dualStack.cfTrace.colo} · LOC {dualStack.cfTrace.loc} · WARP {dualStack.cfTrace.warp}
                    </span>
                  </div>
                )}
              </div>
              {dualStack.remediation && <div className="remediation-note">{dualStack.remediation}</div>}
            </>
          )}
        </div>

        {/* 4. Timezone & Clock Skew */}
        <div className="leak-card">
          <div className="leak-card-head">
            <h4 className="panel-title">
              <Clock size={17} color="var(--accent)" />
              {t('leakCardTz')}
            </h4>
            {timezone ? <StatusBadge status={timezone.status} t={t} /> : <span className="tab-badge badge-neutral">{t('badgeProbing')}</span>}
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{timezone?.label || '...'}</p>
          {timezone && (
            <>
              <div className="leak-list">
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('tzBrowser')}</span>
                  <span className="mono">
                    {timezone.browserTimezone} ({timezone.browserUtcOffset})
                  </span>
                </div>
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('tzIp')}</span>
                  <span className="mono" style={{ color: timezone.timezoneMismatch ? 'var(--amber)' : 'var(--emerald)' }}>
                    {timezone.ipTimezone || t('unknown')} {timezone.ipUtcOffset ? `(${timezone.ipUtcOffset})` : ''}
                  </span>
                </div>
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('tzLangSkew')}</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {timezone.languages.slice(0, 2).join(', ')}
                    {typeof timezone.clockSkewMs === 'number'
                      ? ` · ${t('skewLabel', { val: `${timezone.clockSkewMs >= 0 ? '+' : ''}${timezone.clockSkewMs}` })}`
                      : ''}
                  </span>
                </div>
              </div>
              {timezone.remediation && <div className="remediation-note">{timezone.remediation}</div>}
            </>
          )}
        </div>

        {/* 5. HTTP Headers */}
        <div className="leak-card">
          <div className="leak-card-head">
            <h4 className="panel-title">
              <Globe2 size={17} color="var(--accent)" />
              {t('leakCardHeaders')}
            </h4>
            {headerStatus ? <StatusBadge status={headerStatus} t={t} /> : <span className="tab-badge badge-neutral">{t('badgeProbing')}</span>}
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{headers?.anonymityLabel || '...'}</p>
          {headers && (
            <div className="leak-list">
              {headers.detectedHeaders.length > 0 ? (
                headers.detectedHeaders.map((h) => (
                  <div key={h.header} className="leak-row">
                    <span className="mono" style={{ fontWeight: 600 }}>{h.header}</span>
                    <span className="mono" style={{ color: h.severity === 'leak' ? 'var(--crimson)' : 'var(--amber)' }}>
                      {h.value}
                    </span>
                  </div>
                ))
              ) : (
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('hdrCleanRow')}</span>
                  <span className="tab-badge badge-ok">{t('hdrEliteBadge')}</span>
                </div>
              )}
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>Accept-Language</span>
                <span className="mono" style={{ fontSize: 12 }}>{headers.acceptLanguage || '-'}</span>
              </div>
            </div>
          )}
        </div>

        {/* 6. Browser Fingerprint */}
        <div className="leak-card">
          <div className="leak-card-head">
            <h4 className="panel-title">
              <Fingerprint size={17} color="var(--accent)" />
              {t('leakCardFp')}
            </h4>
            {fingerprint ? <StatusBadge status={fingerprint.status} t={t} /> : <span className="tab-badge badge-neutral">{t('badgeProbing')}</span>}
          </div>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>{fingerprint?.label || '...'}</p>
          {fingerprint && (
            <>
              <div className="leak-list">
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('fpWebdriver')}</span>
                  <span className={`tab-badge ${fingerprint.webdriver ? 'badge-warn' : 'badge-ok'}`}>
                    {fingerprint.webdriver ? t('fpWebdriverYes') : t('fpWebdriverNo')}
                  </span>
                </div>
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('fpCanvas')}</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    #{fingerprint.canvasHash} · {fingerprint.screen}
                  </span>
                </div>
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('fpWebgl')}</span>
                  <span className="mono" style={{ fontSize: 11.5, overflowWrap: 'anywhere' }}>
                    {fingerprint.webglRenderer}
                  </span>
                </div>
                <div className="leak-row">
                  <span style={{ color: 'var(--text-muted)' }}>{t('fpPlatform')}</span>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {fingerprint.platform} · {fingerprint.hardwareConcurrency || '?'} Cores · DNT {fingerprint.doNotTrack}
                  </span>
                </div>
              </div>
              {fingerprint.remediation && <div className="remediation-note">{fingerprint.remediation}</div>}
            </>
          )}
        </div>
      </div>

      {/* 7. Global & AI Latency Radar */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <Zap size={17} color="var(--accent)" />
              {t('leakCardRadar')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 2 }}>{t('radarSub')}</div>
          </div>
          <button type="button" className="btn btn-sm" onClick={onRerunRadar} disabled={radarState.running}>
            {radarState.running ? <Loader2 size={14} className="spinner" /> : <RefreshCw size={14} />}
            {radarState.running ? t('radarRunning') : radarState.items?.length ? t('radarRerun') : t('radarStart')}
          </button>
        </div>

        {!radarState.items?.length && !radarState.running && (
          <div className="alert-box alert-info">
            <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{t('radarIdle')}</span>
          </div>
        )}

        <div className="grid-2">
          {(radarState.items || []).map((item) => {
            const pct = item.reachable ? Math.min(100, Math.max(8, Math.round((item.rttMs / 900) * 100))) : 100;
            const color = !item.reachable
              ? 'var(--crimson)'
              : item.quality === 'fast'
                ? 'var(--emerald)'
                : item.quality === 'medium'
                  ? 'var(--amber)'
                  : 'var(--crimson)';
            return (
              <div key={item.id} className="radar-row">
                <div>
                  <div style={{ fontWeight: 600 }}>{item.name}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{item.region}</div>
                </div>
                <div className="progress-bar-bg">
                  <div className="progress-bar-fill" style={{ width: `${pct}%`, background: color }} />
                </div>
                <div style={{ textAlign: 'right' }}>
                  {item.reachable ? (
                    <span
                      className={`tab-badge ${
                        item.quality === 'fast' ? 'badge-ok' : item.quality === 'medium' ? 'badge-warn' : 'badge-danger'
                      }`}
                    >
                      {item.rttMs} ms
                    </span>
                  ) : (
                    <span className="tab-badge badge-danger">{t('radarBlocked')}</span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
