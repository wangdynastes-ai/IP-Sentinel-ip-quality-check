import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Globe,
  Loader2,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';

export default function DnsLeakTab({
  dns,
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
    !dns
      ? 'alert-info'
      : dns.status === 'leak'
        ? 'alert-danger'
        : dns.status === 'warn'
          ? 'alert-warn'
          : 'alert-ok';

  return (
    <div className="content-stack">
      {/* Header & Standalone Control Bar */}
      <div className="panel">
        <div className="panel-header" style={{ marginBottom: 12 }}>
          <div>
            <h3 className="panel-title">
              <Server size={19} color={dns?.status === 'leak' ? 'var(--crimson)' : 'var(--accent)'} />
              {t('dnsStandaloneTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 3 }}>
              {t('dnsStandaloneSub')}
              {dns?.testedAt ? ` · ${t('leakLastRun', { time: new Date(dns.testedAt).toLocaleTimeString() })}` : ''}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {dns ? (
              <span
                className={`tab-badge ${
                  dns.status === 'leak' ? 'badge-danger' : dns.status === 'warn' ? 'badge-warn' : 'badge-ok'
                }`}
              >
                {dns.status === 'leak' ? t('statusLeak') : dns.status === 'warn' ? t('statusWarn') : t('statusSafe')}
              </span>
            ) : (
              <span className="tab-badge badge-info">{t('badgeProbing')}</span>
            )}
            <button type="button" className="btn btn-sm" onClick={() => onRerun(6)} disabled={running}>
              {running ? <Loader2 size={14} className="spinner" /> : <RefreshCw size={14} />}
              {t('dnsQuickTestBtn')}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => onRerun(12)} disabled={running}>
              {running ? <Loader2 size={15} className="spinner" /> : <Zap size={15} />}
              {t('dnsDeepTestBtn')}
            </button>
          </div>
        </div>

        <div className={`alert-box ${statusTone}`}>
          {dns?.status === 'leak' ? (
            <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : dns?.status === 'warn' ? (
            <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          ) : (
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          )}
          <div style={{ flex: 1 }}>
            <strong>{running ? t('leakBannerRunning') : dns?.label || t('badgeProbing')}</strong>
            {dns?.remediation && <div style={{ fontSize: 12.5, marginTop: 4 }}>{dns.remediation}</div>}
          </div>
        </div>
      </div>

      {/* Prominent Exit IP vs DNS Resolver Summary */}
      <div className="grid-2">
        {/* My HTTP Exit IP Card */}
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Globe size={17} color="var(--accent)" />
              {t('exitIpCardTitle')}
            </h3>
            <span className="tab-badge badge-info">
              {selfGeo?.countryCode || dualStack?.v4Geo?.countryCode || 'HTTP'}
            </span>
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

            {exitIpv6 && exitIpv6 !== primaryExitIp && (
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>IPv6</span>
                <span className="mono" style={{ fontSize: 12.5, overflowWrap: 'anywhere' }}>
                  {exitIpv6}
                  {dualStack?.v6Geo?.countryCode ? ` (${dualStack.v6Geo.countryCode})` : ''}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* DNS Pool & EDNS Client Subnet Summary */}
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Server size={17} color="var(--accent)" />
              {t('dnsSummaryCardTitle')}
            </h3>
            <span className="tab-badge badge-neutral mono">
              {dns ? `${dns.succeededProbes}/${dns.probeCount}` : '-'}
            </span>
          </div>

          <div className="kv-grid" style={{ marginTop: 0 }}>
            <div className="kv-item">
              <span className="kv-label">{t('dnsUniqueServers')}</span>
              <span className="kv-value mono">{dns?.resolvers?.length ?? 0}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('dnsMismatchCount')}</span>
              <span className="kv-value mono" style={{ color: (dns?.mismatchedCount || 0) > 0 ? 'var(--crimson)' : 'var(--emerald)' }}>
                {dns?.mismatchedCount ?? 0}
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('dnsEcsLabel')}</span>
              <span className="kv-value mono">
                {dns?.ecsEntries?.length > 0
                  ? dns.ecsEntries.map((e) => e.ip).join(', ')
                  : t('dnsEcsNone')}
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('dnsExpectedCountry')}</span>
              <span className="kv-value mono">{dns?.expectedCountryCode || selfGeo?.countryCode || '-'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Detected DNS Exit Servers Table */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <Server size={17} color="var(--accent)" />
              {t('dnsTableTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 2 }}>
              {t('dnsTableSub')}
            </div>
          </div>
        </div>

        <div className="data-table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t('dnsColIp')}</th>
                <th>{t('dnsColLocation')}</th>
                <th>{t('dnsColIsp')}</th>
                <th>{t('dnsColHits')}</th>
                <th>{t('dnsColStatus')}</th>
                <th>{t('dnsColAction')}</th>
              </tr>
            </thead>
            <tbody>
              {dns?.resolvers?.length > 0 ? (
                dns.resolvers.map((r) => {
                  const mismatch =
                    dns.expectedCountryCode &&
                    r.countryCode &&
                    r.countryCode.toUpperCase() !== dns.expectedCountryCode.toUpperCase();
                  return (
                    <tr key={r.ip}>
                      <td className="mono" style={{ fontWeight: 700, color: mismatch ? 'var(--crimson)' : 'var(--text-primary)' }}>
                        {r.ip}
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>
                          {r.country ? `${r.country} (${r.countryCode})` : r.rawGeo || t('unknown')}
                        </div>
                        {r.city && <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{r.city}</div>}
                      </td>
                      <td>
                        <div style={{ fontWeight: 500 }}>
                          {r.isp || r.org || t('unknown')}
                          {r.brand && (
                            <span className="tab-badge badge-info" style={{ marginLeft: 6 }}>
                              {r.brand}
                            </span>
                          )}
                        </div>
                        {r.as && <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{r.as}</div>}
                      </td>
                      <td className="mono">
                        {r.hits || 1} / {dns.probeCount}
                      </td>
                      <td>
                        <span className={`tab-badge ${mismatch ? 'badge-danger' : 'badge-ok'}`}>
                          {mismatch ? t('dnsStatusMismatch') : t('dnsStatusMatch')}
                        </span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button type="button" className="pill-btn" onClick={() => copyText(r.ip)}>
                            {copiedIp === r.ip ? <Check size={12} color="var(--ok)" /> : <Copy size={12} />}
                          </button>
                          {onSelectIp && (
                            <button type="button" className="pill-btn" onClick={() => onSelectIp(r.ip)}>
                              <Search size={12} />
                              {t('inspectThisIp')}
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: 22, color: 'var(--text-muted)' }}>
                    {running ? t('leakRunning') : t('dnsNoData')}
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
