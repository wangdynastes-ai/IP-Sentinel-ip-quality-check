import React from 'react';
import { Building2, CheckCircle2, Cpu, Layers, Lock, Network, Radio, ShieldAlert, ShieldCheck, Users } from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';

export default function ProxyTypeTab({ report }) {
  const { t, getIpTypeLabel, getIspStructLabel, getNativeLabel, getNativeDetail, getRpkiDetail } = useI18n();
  const { ipType, nativeCheck, anonymity, network, bgpSecurity, rdap, abuse } = report;

  return (
    <div className="content-stack">
      <div className="grid-2">
        {/* IP Type & Dual-ISP */}
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Cpu size={17} color="var(--accent)" />
              {t('ptTypeTitle')}
            </h3>
            <span className={`tab-badge ${ipType.isDatacenter ? 'badge-warn' : 'badge-ok'}`}>
              {t('ptConfidence', { val: ipType.confidence })}
            </span>
          </div>

          <div style={{ marginBottom: 14 }}>
            <div style={{ fontSize: 20, fontWeight: 700, marginBottom: 4 }}>{getIpTypeLabel(ipType)}</div>
            <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
              {ipType.vendor
                ? `${t('ptVendor', { vendor: ipType.vendor })}${ipType.usage ? ` · ${ipType.usage}` : ''}`
                : t('ptUsage', { usage: ipType.usage })}
            </div>
          </div>

          <div className="progress-bar-bg" style={{ marginBottom: 14 }}>
            <div
              className="progress-bar-fill"
              style={{
                width: `${ipType.confidence}%`,
                background: ipType.isDatacenter ? 'var(--amber)' : 'var(--emerald)',
              }}
            />
          </div>

          {ipType.residentialSpoofed && (
            <div className="alert-box alert-danger" style={{ marginBottom: 14 }}>
              <ShieldAlert size={17} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>{t('ptFakeResBadge')}</strong>
                <div style={{ fontSize: 12, marginTop: 3 }}>{t('ptFakeResAlert')}</div>
              </div>
            </div>
          )}

          {ipType.ispStructure && (
            <div
              className={`alert-box ${
                ipType.ispStructure.code === 'dual_isp' || ipType.ispStructure.code === 'mobile_isp'
                  ? 'alert-ok'
                  : ipType.ispStructure.code === 'pure_idc'
                    ? 'alert-warn'
                    : 'alert-info'
              }`}
              style={{ marginBottom: 14 }}
            >
              <Layers size={17} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>{getIspStructLabel(ipType.ispStructure)}</strong>
                <div style={{ fontSize: 12, marginTop: 3 }}>
                  {t('ptAsnLayer')}: {ipType.ispStructure.asnLayer} ｜ {t('ptOrgLayer')}: {ipType.ispStructure.orgLayer}
                </div>
              </div>
            </div>
          )}

          <div className="kv-grid" style={{ marginTop: 0 }}>
            <div className="kv-item">
              <span className="kv-label">{t('ptIsRes')}</span>
              <span className="kv-value">{ipType.isResidential ? t('yes') : t('no')}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptIsDc')}</span>
              <span className="kv-value">{ipType.isDatacenter ? t('yes') : t('no')}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptIsMob')}</span>
              <span className="kv-value">{ipType.isMobile ? t('yes') : t('no')}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptShared')}</span>
              <span className="kv-value mono">
                {network.sharedDevices
                  ? t('ptSharedVal', {
                      addr: network.sharedDevices.address ?? '-',
                      sub: network.sharedDevices.subnet ?? '-',
                    })
                  : t('ptNoEstimate')}
              </span>
            </div>
          </div>

          <div style={{ marginTop: 14 }}>
            <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8 }}>
              {t('ptSignals')}
            </div>
            <div className="leak-list">
              {ipType.signals.map((sig, idx) => (
                <div key={idx} className="leak-row">
                  <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <CheckCircle2 size={14} color="var(--accent)" />
                    {sig}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Native / Broadcast + BGP RPKI */}
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Radio size={17} color="var(--accent)" />
              {t('ptNativeTitle')}
            </h3>
            <span
              className={`tab-badge ${
                nativeCheck.status === 'native'
                  ? 'badge-ok'
                  : nativeCheck.status === 'broadcast'
                    ? 'badge-warn'
                    : 'badge-info'
              }`}
            >
              {getNativeLabel(nativeCheck)}
            </span>
          </div>

          <div
            className={`alert-box ${
              nativeCheck.status === 'native'
                ? 'alert-ok'
                : nativeCheck.status === 'broadcast'
                  ? 'alert-warn'
                  : 'alert-info'
            }`}
            style={{ marginBottom: 12 }}
          >
            <Building2 size={17} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{getNativeDetail(nativeCheck)}</span>
          </div>

          {bgpSecurity && (
            <div
              className={`alert-box ${
                bgpSecurity.status === 'valid'
                  ? 'alert-ok'
                  : bgpSecurity.status === 'invalid'
                    ? 'alert-danger'
                    : 'alert-info'
              }`}
              style={{ marginBottom: 14, padding: '10px 13px' }}
            >
              <ShieldCheck size={17} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>{getRpkiDetail(bgpSecurity)}</strong>
                <div className="mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                  {bgpSecurity.origin || '-'} · {bgpSecurity.prefix || '-'} · ROA {bgpSecurity.roaCount}
                </div>
              </div>
            </div>
          )}

          {network.asnTopology && (
            <div
              className={`alert-box ${
                network.asnTopology.profile === 'fragmented_stub' || network.asnTopology.profile === 'tiny_stub'
                  ? 'alert-warn'
                  : network.asnTopology.profile === 'major_carrier'
                    ? 'alert-ok'
                    : 'alert-info'
              }`}
              style={{ marginBottom: 14, padding: '10px 13px' }}
            >
              <Network size={17} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>
                  {t('ptTopoTitle')} · {t(`ptTopo_${network.asnTopology.profile}`)}
                </strong>
                <div className="mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                  {(network.asnTopology.v4TotalIps || 0).toLocaleString()} IPv4 · {network.asnTopology.v4PrefixCount} Prefixes ({network.asnTopology.slash24Ratio}% /24) · Up {network.asnTopology.leftNeighbours} / Down {network.asnTopology.rightNeighbours}
                </div>
              </div>
            </div>
          )}

          <div className="kv-grid" style={{ marginTop: 0 }}>
            <div className="kv-item">
              <span className="kv-label">{t('ptRir')}</span>
              <span className="kv-value mono">{rdap?.rir || '-'}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptRegVsGeo')}</span>
              <span className="kv-value mono">
                {nativeCheck.regCountry || '-'} ⟶ {nativeCheck.geoCountry || '-'}
              </span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptNetname')}</span>
              <span className="kv-value mono">{rdap?.netname || '-'}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptInetnum')}</span>
              <span className="kv-value mono">{rdap?.inetnum || network.prefix || '-'}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptStatus')}</span>
              <span className="kv-value mono">{rdap?.status || '-'}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptAbuseMail')}</span>
              <span className="kv-value mono">{rdap?.abuseEmail || '-'}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptCreated')}</span>
              <span className="kv-value mono">{rdap?.created || '-'}</span>
            </div>
            <div className="kv-item">
              <span className="kv-label">{t('ptUpdated')}</span>
              <span className="kv-value mono">{rdap?.updated || '-'}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Proxy / VPN / Tor Matrix */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">
            <Lock size={17} color="var(--accent)" />
            {t('ptMatrixTitle')}
          </h3>
          <span
            className={`tab-badge ${
              anonymity.proxyRiskLevel === 'confirmed' || anonymity.proxyRiskLevel === 'high'
                ? 'badge-danger'
                : anonymity.proxyRiskLevel === 'moderate' || anonymity.tunnelSuspected
                  ? 'badge-warn'
                  : 'badge-ok'
            }`}
          >
            {anonymity.isAnonymous
              ? `${t('ptAnonDetected', { type: anonymity.proxyType })}${anonymity.confidence ? ` · ${t('anonConfidence', { val: anonymity.confidence })}` : ''}`
              : anonymity.tunnelSuspected
                ? `${t('vTunnelSuspected')} · ${anonymity.tunnelScore}%`
                : t('ptAnonClean')}
          </span>
        </div>

        <div className="grid-3" style={{ marginBottom: 14 }}>
          <div className={`verdict-card ${anonymity.isProxy || anonymity.isResidentialProxy ? 'status-danger' : anonymity.tunnelSuspected ? 'status-warn' : 'status-ok'}`}>
            <div className="verdict-icon">
              <Network size={18} />
            </div>
            <div className="verdict-head">{t('ptOpenProxy')}</div>
            <div className="verdict-state" style={{ color: anonymity.isProxy || anonymity.isResidentialProxy ? 'var(--bad)' : anonymity.tunnelSuspected ? 'var(--warn)' : 'var(--ok)' }}>
              {anonymity.isResidentialProxy
                ? t('vResProxy')
                : anonymity.isProxy
                  ? t('vProxyYes')
                  : anonymity.tunnelSuspected
                    ? t('vTunnelSuspected')
                    : t('clean')}
            </div>
            <div className="verdict-detail">
              {anonymity.openProxy?.listed
                ? `${anonymity.openProxy.source}: ${anonymity.openProxy.protocol}${anonymity.openProxy.port ? `:${anonymity.openProxy.port}` : ''}`
                : anonymity.tunnelEscalated || anonymity.tunnelSuspected
                  ? t('vTunnelDetail', { val: anonymity.tunnelScore })
                  : `Open Proxy DB (${(abuse.threatFeeds?.feedStats?.openProxyCount || 0).toLocaleString()})`}
            </div>
          </div>

          <div className={`verdict-card ${anonymity.isVpn ? 'status-warn' : 'status-ok'}`}>
            <div className="verdict-icon">
              <Lock size={18} />
            </div>
            <div className="verdict-head">{t('ptCommercialVpn')}</div>
            <div className="verdict-state" style={{ color: anonymity.isVpn ? 'var(--warn)' : 'var(--ok)' }}>
              {anonymity.isVpn ? t('vVpnYes') : t('clean')}
            </div>
            <div className="verdict-detail">
              {anonymity.vpnProvider || `X4BNet (${abuse.threatFeeds?.feedStats?.x4bnetVpnCount || 0}) · Official VPNs (${(abuse.threatFeeds?.feedStats?.officialVpnCount || abuse.threatFeeds?.feedStats?.mullvadCount || 0).toLocaleString()})`}
            </div>
          </div>

          <div className={`verdict-card ${anonymity.isTor ? 'status-violet' : 'status-ok'}`}>
            <div className="verdict-icon">
              <Users size={18} />
            </div>
            <div className="verdict-head">{t('ptTorExit')}</div>
            <div className="verdict-state" style={{ color: anonymity.isTor ? 'var(--violet)' : 'var(--ok)' }}>
              {anonymity.isTor ? t('vTorYes') : t('clean')}
            </div>
            <div className="verdict-detail">
              Tor Exit List: {abuse.threatFeeds?.torExitListed ? t('abHitBadge') : t('abCleanBadge')} ({abuse.threatFeeds?.feedStats?.torExitCount || 0})
            </div>
          </div>
        </div>

        <div>
          <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8 }}>
            {t('ptEvidenceTitle')}
          </div>
          {anonymity.evidence.length > 0 ? (
            <div className="leak-list">
              {anonymity.evidence.map((ev, i) => (
                <div key={i} className="leak-row">
                  <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <ShieldAlert size={15} color="var(--amber)" />
                    {ev}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="alert-box alert-ok">
              <CheckCircle2 size={16} />
              <span>{t('ptEvidenceClean')}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
