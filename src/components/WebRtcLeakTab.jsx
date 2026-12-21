import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Globe,
  Loader2,
  Network,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';

export default function WebRtcLeakTab({
  webrtc,
  dualStack,
  selfIp,
  selfGeo,
  running,
  onRerun,
  onSelectIp,
}) {
  const { t } = useI18n();
  const [copiedIp, setCopiedIp] = useState(null);

  const copyText = async (ip) => {
    if (!ip) return;
    try {
      await navigator.clipboard.writeText(ip);
      setCopiedIp(ip);
      setTimeout(() => setCopiedIp(null), 1500);
    } catch {
      // clipboard unavailable
    }
  };

  const exitIpv4 = dualStack?.ipv4 || (selfIp && !selfIp.includes(':') ? selfIp : null);
  const exitIpv6 = dualStack?.ipv6 || (selfIp && selfIp.includes(':') ? selfIp : null);
  const primaryExitIp = selfIp || exitIpv4 || exitIpv6 || null;

  const statusTone =
    !webrtc
      ? 'alert-info'
      : webrtc.status === 'leak'
        ? 'alert-danger'
        : webrtc.status === 'warn'
          ? 'alert-warn'
          : 'alert-ok';

  return (
    <div className="content-stack">
      {/* Header & Standalone Control Bar */}
      <div className="panel">
        <div className="panel-header" style={{ marginBottom: 12 }}>
          <div>
            <h3 className="panel-title">
              <Radio size={19} color={webrtc?.status === 'leak' ? 'var(--crimson)' : 'var(--accent)'} />
              {t('rtcStandaloneTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 3 }}>
              {t('rtcStandaloneSub')}
              {webrtc?.testedAt ? ` · ${t('leakLastRun', { time: new Date(webrtc.testedAt).toLocaleTimeString() })}` : ''}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            {webrtc ? (
              <span
                className={`tab-badge ${
                  webrtc.status === 'leak' ? 'badge-danger' : webrtc.status === 'warn' ? 'badge-warn' : 'badge-ok'
                }`}
              >
                {webrtc.status === 'leak' ? t('statusLeak') : webrtc.status === 'warn' ? t('statusWarn') : t('statusSafe')}
              </span>
            ) : (
              <span className="tab-badge badge-info">{t('badgeProbing')}</span>
            )}
            <button type="button" className="btn btn-primary" onClick={onRerun} disabled={running}>
              {running ? <Loader2 size={15} className="spinner" /> : <RefreshCw size={15} />}
              {running ? t('leakRunning') : t('rtcRerunBtn')}
            </button>
          </div>
        </div>

        <div className={`alert-box ${statusTone}`}>
          {webrtc?.status === 'leak' ? (
            <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : webrtc?.status === 'warn' ? (
            <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : (
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          )}
          <div style={{ flex: 1 }}>
            <strong>{running ? t('leakBannerRunning') : webrtc?.label || t('badgeProbing')}</strong>
            {webrtc?.remediation && <div style={{ fontSize: 12.5, marginTop: 4 }}>{webrtc.remediation}</div>}
          </div>
        </div>
      </div>

      {/* Prominent Exit IP vs WebRTC Exposed IP Comparison */}
      <div className="grid-2">
        {/* My HTTP Exit IP Card */}
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Globe size={17} color="var(--accent)" />
              {t('exitIpCardTitle')}
            </h3>
            <span className="tab-badge badge-info">HTTP / HTTPS</span>
          </div>

          <div className="leak-list">
            <div className="leak-row">
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginBottom: 3 }}>{t('exitPrimaryLabel')}</div>
                <div className="mono" style={{ fontSize: 17, fontWeight: 700, overflowWrap: 'anywhere' }}>
                  {primaryExitIp || '-'}
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>
                  {selfGeo?.flagEmoji ? `${selfGeo.flagEmoji} ` : ''}
                  {[selfGeo?.country, selfGeo?.city].filter(Boolean).join(' · ') || t('unknown')}
                  {dualStack?.v4Geo?.isp ? ` · ${dualStack.v4Geo.isp}` : ''}
                </div>
              </div>
              {primaryExitIp && (
                <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                  <button type="button" className="pill-btn" onClick={() => copyText(primaryExitIp)}>
                    {copiedIp === primaryExitIp ? <Check size={12} color="var(--ok)" /> : <Copy size={12} />}
                    {copiedIp === primaryExitIp ? t('copied') : t('copy')}
                  </button>
                  {onSelectIp && (
                    <button type="button" className="pill-btn" onClick={() => onSelectIp(primaryExitIp)}>
                      <Search size={12} />
                      {t('inspectThisIp')}
                    </button>
                  )}
                </div>
              )}
            </div>

            {exitIpv4 && exitIpv4 !== primaryExitIp && (
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>IPv4</span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {exitIpv4}
                  {dualStack?.v4Geo?.countryCode ? ` (${dualStack.v4Geo.countryCode})` : ''}
                </span>
              </div>
            )}

            <div className="leak-row">
              <span style={{ color: 'var(--text-muted)' }}>IPv6</span>
              <span className="mono" style={{ fontSize: 12.5, overflowWrap: 'anywhere' }}>
                {exitIpv6 || t('dualNoV6')}
                {dualStack?.v6Geo?.countryCode ? ` (${dualStack.v6Geo.countryCode})` : ''}
              </span>
            </div>

            {dualStack?.cfTrace && (
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>{t('dualCfEdge')}</span>
                <span className="mono" style={{ fontSize: 12 }}>
                  {dualStack.cfTrace.ip} · PoP {dualStack.cfTrace.colo} · LOC {dualStack.cfTrace.loc}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* WebRTC Exposed Public / Local / mDNS IPs */}
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Network size={17} color={webrtc?.status === 'leak' ? 'var(--crimson)' : 'var(--accent)'} />
              {t('rtcExposedCardTitle')}
            </h3>
            <span className="tab-badge badge-neutral">
              {t('rtcCandidateCount', { count: webrtc?.candidates?.length || webrtc?.rawCount || 0 })}
            </span>
          </div>

          <div className="leak-list">
            {webrtc?.publicDetails?.length > 0 ? (
              webrtc.publicDetails.map((d) => (
                <div key={d.ip} className="leak-row">
                  <div style={{ minWidth: 0 }}>
                    <div
                      className="mono"
                      style={{
                        fontSize: 16,
                        fontWeight: 700,
                        color: d.isLeaked ? 'var(--crimson)' : 'var(--emerald)',
                        overflowWrap: 'anywhere',
                      }}
                    >
                      {d.ip}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
                      {d.version} · {d.country ? `${d.country}${d.city ? ` ${d.city}` : ''}` : t('unknown')}
                      {d.isp ? ` · ${d.isp}` : ''} {d.as ? `(${d.as})` : ''}
                    </div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, flexWrap: 'wrap' }}>
                    <span className={`tab-badge ${d.isLeaked ? 'badge-danger' : 'badge-ok'}`}>
                      {d.isLeaked ? t('webrtcLeakedTag', { ver: d.version }) : t('webrtcMatch')}
                    </span>
                    <button type="button" className="pill-btn" onClick={() => copyText(d.ip)}>
                      {copiedIp === d.ip ? <Check size={12} color="var(--ok)" /> : <Copy size={12} />}
                    </button>
                    {onSelectIp && (
                      <button type="button" className="pill-btn" onClick={() => onSelectIp(d.ip)}>
                        <Search size={12} />
                        {t('inspectThisIp')}
                      </button>
                    )}
                  </div>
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
              <span className="mono" style={{ fontSize: 12.5 }}>
                {webrtc?.localIps?.length ? webrtc.localIps.join(', ') : t('webrtcLanHidden')}
              </span>
            </div>
            <div className="leak-row">
              <span style={{ color: 'var(--text-muted)' }}>{t('webrtcMdns')}</span>
              <span className="mono" style={{ fontSize: 12, overflowWrap: 'anywhere' }}>
                {webrtc?.mdnsHosts?.length ? webrtc.mdnsHosts.join(', ') : '-'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* ICE Candidates Telemetry Table */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <Radio size={17} color="var(--accent)" />
              {t('rtcTableTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 2 }}>
              STUN: {(webrtc?.stunServers || []).map((s) => s.replace(/^stun:/, '')).join(' · ') || 'Google / Cloudflare / Twilio STUN'}
            </div>
          </div>
        </div>

        <div className="data-table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t('rtcColAddr')}</th>
                <th>{t('rtcColType')}</th>
                <th>{t('rtcColProto')}</th>
                <th>{t('rtcColScope')}</th>
                <th>{t('rtcColVerdict')}</th>
              </tr>
            </thead>
            <tbody>
              {webrtc?.candidates?.length > 0 ? (
                webrtc.candidates.map((c, idx) => (
                  <tr key={`${c.address}-${c.port}-${idx}`}>
                    <td className="mono" style={{ fontWeight: 600 }}>
                      {c.address}
                      {c.port ? `:${c.port}` : ''}
                    </td>
                    <td>
                      <span className="tab-badge badge-neutral mono">{c.type}</span>
                    </td>
                    <td className="mono">{c.protocol} · {c.version}</td>
                    <td>
                      <span className={`tab-badge ${c.scope === 'public' ? 'badge-info' : c.scope === 'local' ? 'badge-warn' : 'badge-ok'}`}>
                        {c.scope === 'public' ? t('rtcScopePublic') : c.scope === 'local' ? t('rtcScopeLocal') : 'mDNS'}
                      </span>
                    </td>
                    <td>
                      {c.isLeaked ? (
                        <span className="tab-badge badge-danger">{t('statusLeak')}</span>
                      ) : c.scope === 'local' ? (
                        <span className="tab-badge badge-warn">{t('statusWarn')}</span>
                      ) : (
                        <span className="tab-badge badge-ok">{t('statusSafe')}</span>
                      )}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: 20, color: 'var(--text-muted)' }}>
                    {running ? t('leakRunning') : t('rtcNoCandidates')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
