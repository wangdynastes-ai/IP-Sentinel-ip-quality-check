import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Compass,
  Copy,
  Cpu,
  Globe,
  Layers,
  Lightbulb,
  Loader2,
  Lock,
  Map as MapIcon,
  Network,
  Radio,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wifi,
  XCircle,
} from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';
import PurityGauge from './PurityGauge.jsx';
import WorldMap from './WorldMap.jsx';

export default function OverviewTab({ report, theme, onSelectIp }) {
  const { t, getIpTypeLabel, getIspStructLabel, getNativeLabel, getNativeDetail } = useI18n();
  const [copied, setCopied] = useState(false);
  const [probeLoading, setProbeLoading] = useState(false);
  const [probeData, setProbeData] = useState(null);
  const [probeError, setProbeError] = useState(null);

  const copyIp = async () => {
    try {
      await navigator.clipboard.writeText(report.ip);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // clipboard unavailable
    }
  };

  const runLiveProbe = async () => {
    setProbeLoading(true);
    setProbeError(null);
    try {
      const hostParam = report.resolvedFrom ? `&host=${encodeURIComponent(report.resolvedFrom)}` : '';
      const res = await fetch(`/api/probe?ip=${encodeURIComponent(report.ip)}${hostParam}`).then((r) => r.json());
      if (!res.ok) throw new Error(res.error || 'Probe failed');
      setProbeData(res);
    } catch (err) {
      setProbeError(err.message);
    } finally {
      setProbeLoading(false);
    }
  };

  const {
    geo,
    geoConsensus,
    network,
    bgpSecurity,
    ipType,
    nativeCheck,
    purity,
    anonymity,
    abuse,
    subnetContamination,
    scenarios = [],
    recommendations = [],
    dnsbl,
    sources,
  } = report;

  const ispLabel = getIspStructLabel(ipType.ispStructure);
  const cves = abuse.shodan?.cves?.length || 0;
  const neighbors = subnetContamination?.pollutedNeighbors || 0;

  const verdicts = [
    {
      title: t('vProxyTitle'),
      state: anonymity.isResidentialProxy
        ? t('vResProxy')
        : anonymity.isProxy
          ? t('vProxyYes')
          : anonymity.tunnelSuspected
            ? t('vTunnelSuspected')
            : t('vProxyNo'),
      detail: anonymity.isProxy || anonymity.isResidentialProxy
        ? `${t('vProxyDetailYes', { type: anonymity.proxyType })}${anonymity.confidence ? ` · ${t('anonConfidence', { val: anonymity.confidence })}` : ''}`
        : anonymity.tunnelSuspected
          ? t('vTunnelDetail', { val: anonymity.tunnelScore })
          : t('vProxyDetailNo'),
      tone: anonymity.isProxy || anonymity.isResidentialProxy ? 'danger' : anonymity.tunnelSuspected ? 'warn' : 'ok',
      Icon: Network,
    },
    {
      title: t('vVpnTitle'),
      state: anonymity.isVpn ? t('vVpnYes') : t('vVpnNo'),
      detail: anonymity.vpnProvider
        ? `${t('vVpnDetailYes', { provider: anonymity.vpnProvider })}${anonymity.confidence ? ` · ${anonymity.confidence}%` : ''}`
        : t('vVpnDetailNo'),
      tone: anonymity.isVpn ? 'warn' : 'ok',
      Icon: Lock,
    },
    {
      title: t('vTorTitle'),
      state: anonymity.isTor ? t('vTorYes') : t('vTorNo'),
      detail: abuse.threatFeeds?.torExitListed ? t('vTorDetailYes') : t('vTorDetailNo'),
      tone: anonymity.isTor ? 'violet' : 'ok',
      Icon: Shield,
    },
    {
      title: t('vIspTitle'),
      state: ispLabel.split('（')[0].split('(')[0].trim(),
      detail: ipType.vendor || getIpTypeLabel(ipType),
      tone: ipType.ispStructure?.code === 'pure_idc' ? 'warn' : 'ok',
      Icon: Server,
    },
    {
      title: t('vAbuseTitle'),
      state:
        dnsbl.listedCount > 0
          ? t('vAbuseHits', { count: dnsbl.listedCount })
          : abuse.isAbuser
            ? t('vAbuseFlag')
            : t('vAbuseClean'),
      detail: t('vAbuseDetail', { hits: dnsbl.listedCount, total: dnsbl.totalChecked, neighbors }),
      tone: dnsbl.listedCount >= 2 || abuse.isAbuser ? 'danger' : dnsbl.listedCount === 1 || neighbors >= 3 ? 'warn' : 'ok',
      Icon: AlertTriangle,
    },
    {
      title: t('vAttackTitle'),
      state: abuse.isAttackSource ? t('vAttackYes') : cves > 0 ? t('vAttackCve', { count: cves }) : t('vAttackClean'),
      detail: abuse.isAttackSource
        ? t('vAttackDetailYes', { count: abuse.attackEvidence.length })
        : t('vAttackDetailNo', { ports: abuse.shodan?.ports?.length || 0, rpki: bgpSecurity?.status || '-' }),
      tone: abuse.isAttackSource ? 'danger' : cves > 0 ? 'warn' : 'ok',
      Icon: ShieldAlert,
    },
  ];

  const toneColor = { ok: 'var(--ok)', warn: 'var(--warn)', danger: 'var(--bad)', violet: 'var(--violet)' };

  const nativeTagClass =
    nativeCheck.status === 'native'
      ? 'tag-ok'
      : nativeCheck.status === 'broadcast'
        ? 'tag-warn'
        : nativeCheck.status === 'anycast'
          ? 'tag-info'
          : 'tag-neutral';
  const typeTagClass = ipType.isDatacenter ? 'tag-warn' : ipType.isResidential || ipType.isMobile ? 'tag-ok' : 'tag-info';
  const ispTagClass =
    ipType.ispStructure?.code === 'dual_isp' || ipType.ispStructure?.code === 'mobile_isp'
      ? 'tag-ok'
      : ipType.ispStructure?.code === 'pure_idc'
        ? 'tag-warn'
        : 'tag-info';
  const rpkiTagClass =
    bgpSecurity?.status === 'valid' ? 'tag-ok' : bgpSecurity?.status === 'invalid' ? 'tag-danger' : 'tag-neutral';

  const geoSummaryText = geoConsensus?.hasDrift
    ? t('geoDriftSummary', { list: geoConsensus.distinctCountries.join(' vs '), pct: geoConsensus.agreementPct })
    : t('geoConsensusSummary', { count: geoConsensus?.totalSources || 0, code: geoConsensus?.consensusCode || '-' });

  const locationText = [geo.country, geo.region, geo.city].filter(Boolean).join(' · ') || t('unknown');

  return (
    <div className="content-stack">
      {report.resolvedFrom && (
        <div className="alert-box alert-info">
          <Globe size={17} style={{ flexShrink: 0, marginTop: 2 }} />
          <div style={{ flex: 1 }}>
            <strong>{t('resolvedBanner')}</strong> <span className="mono">{report.resolvedFrom}</span> · {t('resolvedUsing')}{' '}
            <span className="mono">{report.ip}</span>
            {report.allResolvedIps && report.allResolvedIps.ipv4.length + report.allResolvedIps.ipv6.length > 1 && (
              <div className="tag-row" style={{ marginTop: 8 }}>
                <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{t('switchResolvedIp')}</span>
                {[...report.allResolvedIps.ipv4, ...report.allResolvedIps.ipv6].map((cand) => (
                  <button
                    key={cand}
                    type="button"
                    className={`pill-btn mono ${cand === report.ip ? 'active' : ''}`}
                    onClick={() => onSelectIp(cand)}
                  >
                    {cand}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ---------- Hero ---------- */}
      <section className={`panel hero aura-${purity.level || 'good'}`}>
        <div style={{ minWidth: 0 }}>
          <div className="hero-eyebrow">
            <span style={{ fontSize: 18 }} aria-hidden="true">
              {geo.flagEmoji}
            </span>
            <span style={{ fontWeight: 600 }}>{locationText}</span>
            <span className="tab-badge badge-info">{report.version}</span>
            {report.cached && <span className="tab-badge badge-neutral">{t('cachedHit')}</span>}
            <span className="tab-badge badge-neutral">{t('mapTotalTime', { ms: report.totalDurationMs })}</span>
          </div>

          <div className="hero-ip-row">
            <span className="ip-address-big">{report.ip}</span>
            <button type="button" className="copy-btn" onClick={copyIp}>
              {copied ? <Check size={13} color="var(--ok)" /> : <Copy size={13} />}
              {copied ? t('copied') : t('copy')}
            </button>
          </div>

          <div className="tag-row">
            <span className={`tag ${typeTagClass}`}>
              <Cpu size={13} />
              {getIpTypeLabel(ipType)}
            </span>
            <span className={`tag ${nativeTagClass}`}>
              <Radio size={13} />
              {getNativeLabel(nativeCheck)}
            </span>
            {ipType.ispStructure && (
              <span className={`tag ${ispTagClass}`}>
                <Layers size={13} />
                {ispLabel}
              </span>
            )}
            {bgpSecurity && (
              <span className={`tag ${rpkiTagClass}`}>
                <ShieldCheck size={13} />
                {bgpSecurity.status === 'valid'
                  ? t('rpkiValid')
                  : bgpSecurity.status === 'invalid'
                    ? t('rpkiInvalid')
                    : t('rpkiUnknown')}
              </span>
            )}
            {report.whitelist?.isWhitelisted && (
              <span className="tag tag-ok">
                <CheckCircle2 size={13} />
                {t('wlHeroBadge', { label: report.whitelist.primaryLabel || 'Verified' })}
              </span>
            )}
            {ipType.residentialSpoofed && <span className="tag tag-danger">{t('ptFakeResBadge')}</span>}
            {anonymity.isTor && <span className="tag tag-violet">{t('vTorYes')}</span>}
            {anonymity.isVpn && <span className="tag tag-warn">VPN{anonymity.vpnProvider ? ` · ${anonymity.vpnProvider}` : ''}</span>}
            {anonymity.isResidentialProxy && <span className="tag tag-danger">{t('vResProxy')}</span>}
            {!anonymity.isResidentialProxy && anonymity.isProxy && <span className="tag tag-danger">{t('vProxyYes')}</span>}
            {anonymity.tunnelSuspected && <span className="tag tag-warn">{t('vTunnelSuspected')}</span>}
            {abuse.isAttackSource && <span className="tag tag-danger">{t('vAttackYes')}</span>}
          </div>

          <dl className="facts">
            <div className="fact">
              <dt>
                {t('geoLocation')} · {t('geoConsensusTag', { pct: geoConsensus?.agreementPct ?? 100 })}
              </dt>
              <dd>
                {locationText}
                {geo.countryCode ? ` (${geo.countryCode})` : ''}
              </dd>
            </div>
            <div className="fact">
              <dt>{t('asnPrefix')}</dt>
              <dd className="mono" style={{ fontSize: 13 }}>
                {network.asn || t('unknown')} {network.prefix ? `· ${network.prefix}` : ''}
              </dd>
            </div>
            <div className="fact">
              <dt>{t('ispVendor')}</dt>
              <dd>
                {network.isp}
                {ipType.vendor && !network.isp.toLowerCase().includes(ipType.vendor.toLowerCase().split(' ')[0])
                  ? ` · ${ipType.vendor}`
                  : network.org && network.org !== network.isp
                    ? ` (${network.org})`
                    : ''}
              </dd>
            </div>
            <div className="fact">
              <dt>{t('ptrFcrdns')}</dt>
              <dd style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="mono" style={{ fontSize: 12.5 }}>
                  {network.ptr || t('noPtr')}
                </span>
                {network.ptr && (
                  <span className={`tab-badge ${network.fcrdnsVerified ? 'badge-ok' : 'badge-warn'}`}>
                    {network.fcrdnsVerified ? t('fcrdnsPass') : t('fcrdnsFail')}
                  </span>
                )}
              </dd>
            </div>
            <div className="fact">
              <dt>{t('timezoneLabel')}</dt>
              <dd className="mono" style={{ fontSize: 13 }}>
                {geo.timezone || t('unknown')} {geo.utcOffset ? `(${geo.utcOffset})` : ''}
              </dd>
            </div>
            <div className="fact">
              <dt>{t('cSegmentLabel')}</dt>
              <dd style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="mono" style={{ fontSize: 13 }}>
                  {subnetContamination?.cidr24 || '-'}
                </span>
                <span
                  className={`tab-badge ${
                    subnetContamination?.level === 'clean'
                      ? 'badge-ok'
                      : subnetContamination?.level === 'low'
                        ? 'badge-info'
                        : subnetContamination?.level === 'medium'
                          ? 'badge-warn'
                          : 'badge-danger'
                  }`}
                >
                  {t('cSegmentPolluted', { count: neighbors })}
                </span>
              </dd>
            </div>
          </dl>
        </div>

        <PurityGauge purity={purity} />
      </section>

      {/* ---------- Six-dimension verdicts ---------- */}
      <div className="grid-6">
        {verdicts.map((v) => {
          const VIcon = v.Icon;
          return (
            <div key={v.title} className={`verdict-card status-${v.tone}`}>
              <div className="verdict-icon">
                <VIcon size={18} />
              </div>
              <div className="verdict-head">{v.title}</div>
              <div className="verdict-state" style={{ color: toneColor[v.tone] }}>
                {v.state}
              </div>
              <div className="verdict-detail">{v.detail}</div>
            </div>
          );
        })}
      </div>

      {/* ---------- Map + GeoIP consensus ---------- */}
      <div className="grid-map">
        <div className="panel map-panel">
          <div className="panel-header" style={{ margin: '6px 6px 0' }}>
            <h3 className="panel-title">
              <MapIcon />
              {t('mapTitle')}
            </h3>
          </div>
          <WorldMap geo={geo} theme={theme} height={310} />
          <div className="map-note">
            <Radio size={14} style={{ flexShrink: 0, marginTop: 2, color: 'var(--accent)' }} />
            <span>
              <strong>{t('nativeForensicsLabel')}</strong> {getNativeDetail(nativeCheck)}
            </span>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Compass />
              {t('geoMatrixTitle')}
            </h3>
            <span className={`tab-badge ${geoConsensus?.hasDrift ? 'badge-warn' : 'badge-ok'}`}>
              {t('geoAgreeBadge', { pct: geoConsensus?.agreementPct ?? 100 })}
            </span>
          </div>
          <p style={{ margin: '0 0 12px', fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.6 }}>{geoSummaryText}</p>
          <div className="leak-list" style={{ gap: 6 }}>
            {(geoConsensus?.entries || []).map((entry) => {
              const outlier =
                geoConsensus.consensusCode && entry.countryCode && entry.countryCode !== geoConsensus.consensusCode;
              return (
                <div key={entry.source} className="factor-item">
                  <span style={{ fontWeight: 600 }}>{entry.source}</span>
                  <span style={{ fontSize: 12, color: 'var(--text-2)', flex: 1, textAlign: 'right' }}>
                    {entry.city && entry.city !== '-' ? entry.city : entry.country}
                  </span>
                  <span className={`tab-badge ${outlier ? 'badge-warn' : 'badge-ok'}`}>{entry.countryCode || '-'}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* ---------- Scenarios ---------- */}
      {scenarios.length > 0 && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                <Sparkles />
                {t('scenariosTitle')}
              </h3>
              <div className="panel-subtitle" style={{ marginLeft: 42 }}>
                {t('scenariosSub')}
              </div>
            </div>
            <span className="tab-badge badge-info">{t('scenariosBadge')}</span>
          </div>

          <div className="grid-4">
            {scenarios.map((sc) => {
              const isUnsupported = sc.status === 'unsupported' || sc.regionUnsupported;
              const color = isUnsupported
                ? 'var(--bad)'
                : sc.status === 'pass'
                  ? 'var(--ok)'
                  : sc.status === 'caution'
                    ? 'var(--warn)'
                    : 'var(--bad)';
              const verdictText = isUnsupported
                ? t('scUnsupported')
                : sc.status === 'pass'
                  ? t('scPass')
                  : sc.status === 'caution'
                    ? t('scCaution')
                    : t('scBlock');
              return (
                <div key={sc.id} className="scenario-card" style={isUnsupported ? { borderColor: 'rgba(251, 113, 133, 0.35)' } : undefined}>
                  <div className="scenario-top">
                    <strong style={{ fontSize: 13 }}>{sc.name}</strong>
                    <span className="scenario-score" style={{ color }}>
                      {sc.score}
                      <small>%</small>
                    </span>
                  </div>
                  <div className="progress-bar-bg">
                    <div className="progress-bar-fill" style={{ width: `${sc.score}%`, background: color }} />
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    {isUnsupported ? (
                      <span className="tab-badge badge-danger">{verdictText}</span>
                    ) : (
                      <span style={{ fontSize: 12, fontWeight: 650, color }}>{verdictText}</span>
                    )}
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-3)', lineHeight: 1.5 }}>
                    {sc.reasons.slice(0, 2).join('; ')}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* ---------- Recommendations + probe ---------- */}
      <div className="grid-2">
        <section className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Lightbulb />
              {t('recsTitle')}
            </h3>
            <span className="tab-badge badge-neutral">{t('recsCount', { count: recommendations.length })}</span>
          </div>
          <div className="leak-list">
            {recommendations.map((rec, i) => (
              <div
                key={i}
                className={`alert-box ${
                  rec.severity === 'danger'
                    ? 'alert-danger'
                    : rec.severity === 'warn'
                      ? 'alert-warn'
                      : rec.severity === 'ok'
                        ? 'alert-ok'
                        : 'alert-info'
                }`}
              >
                <div>
                  <div style={{ fontWeight: 650, marginBottom: 2 }}>{rec.title}</div>
                  <div style={{ fontSize: 12, opacity: 0.9 }}>{rec.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                <Wifi />
                {t('probeTitle')}
              </h3>
              <div className="panel-subtitle" style={{ marginLeft: 42 }}>
                {t('probeSub')}
              </div>
            </div>
            {!report.isSpecial && (
              <button type="button" className="btn btn-sm btn-primary" onClick={runLiveProbe} disabled={probeLoading}>
                {probeLoading ? <Loader2 size={14} className="spinner" /> : <Wifi size={14} />}
                {probeLoading ? t('probeRunning') : t('probeRun')}
              </button>
            )}
          </div>

          {probeError && (
            <div className="alert-box alert-danger" style={{ marginBottom: 10 }}>
              {probeError}
            </div>
          )}

          {probeData && probeData.ip === report.ip ? (
            <div className="leak-list">
              {probeData.tcp.map((p) => (
                <div key={p.port} className="leak-row">
                  <span style={{ fontWeight: 500 }}>{p.service}</span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className={`tab-badge ${p.open ? 'badge-ok' : 'badge-neutral'}`}>
                      {p.open ? t('probeOpen') : t('probeClosed', { err: p.error || '-' })}
                    </span>
                    <span className="mono" style={{ fontSize: 12, color: 'var(--text-3)' }}>
                      {p.latencyMs} ms
                    </span>
                  </div>
                </div>
              ))}
              {probeData.tls?.ok ? (
                <>
                  <div className="leak-row">
                    <span style={{ color: 'var(--text-3)' }}>{t('probeTlsProto')}</span>
                    <span className="mono" style={{ fontSize: 12 }}>
                      {probeData.tls.protocol} · {probeData.tls.cipher}
                    </span>
                  </div>
                  <div className="leak-row">
                    <span style={{ color: 'var(--text-3)' }}>{t('probeCertCn')}</span>
                    <span className="mono" style={{ fontSize: 12 }}>
                      {probeData.tls.subjectCn || '-'} · {probeData.tls.issuer || '-'}
                    </span>
                  </div>
                  <div className="leak-row">
                    <span style={{ color: 'var(--text-3)' }}>{t('probeCertValid')}</span>
                    <span className="mono" style={{ fontSize: 11.5 }}>
                      {probeData.tls.validFrom} ~ {probeData.tls.validTo}
                    </span>
                  </div>
                </>
              ) : (
                <div className="leak-row">
                  <span style={{ color: 'var(--text-3)' }}>{t('probeNoTls')}</span>
                  <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{probeData.tls?.error || '-'}</span>
                </div>
              )}
            </div>
          ) : (
            <div style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.7 }}>{t('probeIntro')}</div>
          )}
        </section>
      </div>

      {/* ---------- Engine telemetry ---------- */}
      <section className="panel">
        <div className="panel-header">
          <h3 className="panel-title">
            <Activity />
            {t('enginesTitle')}
          </h3>
          <span className="tab-badge badge-info">
            {t('enginesOnline', { ok: sources.filter((s) => s.ok).length, total: sources.length })}
          </span>
        </div>
        <div className="chip-wrap">
          {sources.map((src) => (
            <span key={src.id} className={`port-chip ${!src.ok && !src.skipped ? 'risky' : ''}`} title={src.error || t('normal')}>
              {src.ok ? (
                <CheckCircle2 size={13} color="var(--ok)" />
              ) : (
                <XCircle size={13} color={src.skipped ? 'var(--text-3)' : 'var(--warn)'} />
              )}
              <span>{src.name}</span>
              <span style={{ color: 'var(--text-3)', fontSize: 11 }}>
                {src.ok ? (src.latencyMs ? `${src.latencyMs}ms` : t('localDb')) : src.skipped ? t('skipped') : t('timeout')}
              </span>
            </span>
          ))}
        </div>
      </section>
    </div>
  );
}
