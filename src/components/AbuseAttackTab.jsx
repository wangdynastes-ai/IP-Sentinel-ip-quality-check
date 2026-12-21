import React, { useState } from 'react';
import {
  AlertOctagon,
  Bug,
  CheckCircle2,
  ExternalLink,
  Flame,
  Network,
  Radar,
  ServerCrash,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';

export default function AbuseAttackTab({ report, onSelectIp }) {
  const { t, getDnsblCategory } = useI18n();
  const [dnsblFilter, setDnsblFilter] = useState('all');
  const { abuse, dnsbl, subnetContamination, whitelist } = report;
  const shodan = abuse.shodan;
  const sans = abuse.sansIsc;
  const sfs = abuse.stopForumSpam;
  const feeds = abuse.threatFeeds || {};
  const wl = whitelist || { isWhitelisted: false, matchCount: 0, dnswl: null, matches: [] };

  const noticeCount = (dnsbl.results || []).filter((item) =>
    ['suspicious', 'attribute', 'unknown_code'].includes(item.status)
  ).length;

  const filteredDnsbl = (dnsbl.results || []).filter((item) => {
    if (dnsblFilter === 'listed') return item.status === 'listed';
    if (dnsblFilter === 'notices') return ['suspicious', 'attribute', 'unknown_code'].includes(item.status);
    if (dnsblFilter === 'attack') return item.category === 'attack' || item.category === 'botnet';
    if (dnsblFilter === 'abuse') return item.category === 'abuse' || item.category === 'proxy' || item.category === 'tor';
    return true;
  });

  const formatCodeDetail = (detail) => {
    if (!detail) return '';
    const key = detail.codeKey ? `dnsblCode_${detail.codeKey}` : '';
    if (key && t(key) !== key) return t(key);
    return detail.detail || '';
  };

  const hasProData = Boolean(abuse.abuseIpdb || abuse.ipqs || abuse.virusTotal);

  const feedRows = [
    { name: 'Spamhaus DROP / DROPv6 (IPv4+IPv6 · EDROP)', hit: Boolean(feeds.spamhausDrop?.listed), extra: feeds.spamhausDrop?.listed ? `${feeds.spamhausDrop.cidr} ${feeds.spamhausDrop.sbl || ''}` : null },
    { name: 'FireHOL Level 1 (High-Confidence CIDR)', hit: Boolean(feeds.fireholL1?.listed), extra: feeds.fireholL1?.listed ? feeds.fireholL1.cidr : null },
    { name: 'FireHOL Level 2 (20k Active Attack CIDR)', hit: Boolean(feeds.fireholL2?.listed), extra: feeds.fireholL2?.listed ? feeds.fireholL2.cidr : null },
    { name: 'FireHOL Level 3 (15k 30d Attack/Exploit CIDR)', hit: Boolean(feeds.fireholL3?.listed), extra: feeds.fireholL3?.listed ? feeds.fireholL3.cidr : null },
    { name: 'FireHOL Level 4 (172k Extended Attack/Hijack CIDR)', hit: Boolean(feeds.fireholL4?.listed), extra: feeds.fireholL4?.listed ? feeds.fireholL4.cidr : null },
    { name: 'FireHOL Webserver (Web Exploit / SQLi CIDR)', hit: Boolean(feeds.fireholWebserver?.listed), extra: feeds.fireholWebserver?.listed ? feeds.fireholWebserver.cidr : null },
    { name: 'FireHOL Webclient (Malware / Phishing CIDR)', hit: Boolean(feeds.fireholWebclient?.listed), extra: feeds.fireholWebclient?.listed ? feeds.fireholWebclient.cidr : null },
    { name: 'FireHOL Abusers 30d (174k Aggregated CIDR)', hit: Boolean(feeds.fireholAbusers30d?.listed), extra: feeds.fireholAbusers30d?.listed ? feeds.fireholAbusers30d.cidr : null },
    { name: 'SANS DShield Top 20 Attacking /24 Subnets', hit: Boolean(feeds.dshieldTop20?.listed), extra: feeds.dshieldTop20?.listed ? feeds.dshieldTop20.cidr : null },
    { name: 'AbuseIPDB 100%-Confidence (249k 60d Feed)', hit: Boolean(feeds.abuseipdbS100Listed) },
    { name: 'C2IntelFeeds 30d Active C2 (Cobalt Strike / Malware)', hit: Boolean(feeds.c2Intel?.listed), extra: feeds.c2Intel?.listed ? feeds.c2Intel.ioc : null },
    { name: 'abuse.ch Feodo Botnet C2', hit: Boolean(feeds.feodoBotnetC2) },
    { name: 'Cybercrime Tracker Malware / C2', hit: Boolean(feeds.cybercrimeListed) },
    { name: 'CriticalPath Compromised Hosts', hit: Boolean(feeds.criticalPathCompromisedListed) },
    { name: 'RomainMarcoux Malicious IP (40k Active Threats)', hit: Boolean(feeds.romain40kListed) },
    { name: 'Blocklist.de (48h Attackers)', hit: Boolean(feeds.blocklistDeActiveAttacker) },
    { name: 'CINS Army Threat Actors', hit: Boolean(feeds.cinsArmyThreatActor) },
    { name: 'Proofpoint Emerging Threats', hit: Boolean(feeds.emergingThreatsCompromised) },
    { name: 'IPsum Level 2+ Multi-Feed (42k)', hit: Boolean(feeds.ipsumListed) },
    { name: 'ThreatView High-Confidence Threats (17k)', hit: Boolean(feeds.threatviewListed) },
    { name: 'BinaryDefense Artillery Honeypot Banlist', hit: Boolean(feeds.binaryDefenseListed) },
    { name: 'BruteForceBlocker SSH Attackers', hit: Boolean(feeds.bruteforceBlockerListed) },
    { name: 'GreenSnow Live Attackers', hit: Boolean(feeds.greenSnowAttacker) },
    { name: 'StopForumSpam 180d Bulk Spammers (280k)', hit: Boolean(feeds.stopforumspam180dListed || feeds.stopforumspam30dListed) },
    { name: 'CleanTalk 30d Spam & Bot Abuse (38k)', hit: Boolean(feeds.cleantalk30dListed) },
    { name: 'BotScout 30d Automated Spam-Bots', hit: Boolean(feeds.botScout30dListed) },
    { name: 'Tor Project Official Exit Nodes', hit: Boolean(feeds.torExitListed) },
    { name: 'Tor Full Network Relays (10.7k Guard/Middle/Exit)', hit: Boolean(feeds.torRelayListed) },
    { name: 'X4BNet Commercial VPN (IPv4+IPv6 CIDR)', hit: Boolean(feeds.x4bnetVpn?.listed), extra: feeds.x4bnetVpn?.listed ? feeds.x4bnetVpn.cidr : null },
    { name: 'Global Datacenter / VPN Ranges (123k IPv4+IPv6 CIDR)', hit: Boolean(feeds.x4bnetDc?.listed), infoOnly: true, extra: feeds.x4bnetDc?.listed ? feeds.x4bnetDc.cidr : null },
    { name: 'Official Cloud Regions (GCP / Oracle Cloud / DigitalOcean · 3.5k)', hit: Boolean(feeds.officialCloud?.listed), infoOnly: true, extra: feeds.officialCloud?.listed ? `${feeds.officialCloud.provider}${feeds.officialCloud.region ? ` · ${feeds.officialCloud.region}` : ''} (${feeds.officialCloud.cidr})` : null },
    { name: 'IPcat Named Datacenters (3.4k Ranges)', hit: Boolean(feeds.ipcatDc?.listed), infoOnly: true, extra: feeds.ipcatDc?.listed ? `${feeds.ipcatDc.vendor}` : null },
    { name: 'Verified Official Crawlers (9 Search & AI Bots)', hit: Boolean(feeds.verifiedCrawler?.listed), infoOnly: true, extra: feeds.verifiedCrawler?.listed ? `${feeds.verifiedCrawler.bot} (${feeds.verifiedCrawler.cidr})` : null },
    { name: 'Mullvad VPN Official Relays', hit: Boolean(feeds.mullvadVpn?.listed), extra: feeds.mullvadVpn?.listed ? feeds.mullvadVpn.hostname : null },
    { name: 'NordVPN Official Servers', hit: Boolean(feeds.nordVpn?.listed), extra: feeds.nordVpn?.listed ? feeds.nordVpn.hostname : null },
    { name: 'IVPN Official Relays', hit: Boolean(feeds.ivpn?.listed), extra: feeds.ivpn?.listed ? feeds.ivpn.hostname : null },
    { name: 'Riseup VPN Official Gateways', hit: Boolean(feeds.riseupVpn?.listed), extra: feeds.riseupVpn?.listed ? `${feeds.riseupVpn.hostname || ''}${feeds.riseupVpn.location ? ` (${feeds.riseupVpn.location})` : ''}` : null },
    { name: 'Tailscale Official DERP Relays (IPv4+IPv6)', hit: Boolean(feeds.tailscaleDerp?.listed), extra: feeds.tailscaleDerp?.listed ? `${feeds.tailscaleDerp.hostname || ''} · ${feeds.tailscaleDerp.regionName || ''}` : null },
    { name: 'Live Open Proxy Lists (7 Feeds: Monosans / Proxifly / JetKai / ProxyScrape / SpeedX / FireHOL)', hit: Boolean(feeds.openProxy?.listed), extra: feeds.openProxy?.listed ? `${feeds.openProxy.source} · ${feeds.openProxy.protocol}${feeds.openProxy.port ? `:${feeds.openProxy.port}` : ''}` : null },
  ];

  const wlRows = [
    {
      name: t('wlDnswlRow'),
      hit: Boolean(wl.dnswl?.listed),
      extra: wl.dnswl?.listed ? `${wl.dnswl.rawCode} · ${wl.dnswl.categoryLabel} (${wl.dnswl.trustLabel})` : wl.dnswl?.reason || 'NXDOMAIN',
    },
    {
      name: t('wlMailspikeRow'),
      hit: Boolean(wl.mailspikeWl?.listed),
      extra: wl.mailspikeWl?.listed ? `${wl.mailspikeWl.rawCode} · ${wl.mailspikeWl.trustLabel}` : wl.mailspikeWl?.reason || 'NXDOMAIN',
    },
    {
      name: t('wlCdnRow'),
      hit: (feeds.officialWhitelistInfra || []).some((m) => m.category === 'cdn'),
      extra: (feeds.officialWhitelistInfra || []).filter((m) => m.category === 'cdn').map((m) => `${m.name} (${m.cidr})`).join(', ') || null,
    },
    {
      name: t('wlPlatformRow'),
      hit: (feeds.officialWhitelistInfra || []).some((m) => m.category === 'platform'),
      extra: (feeds.officialWhitelistInfra || []).filter((m) => m.category === 'platform').map((m) => `${m.name} (${m.cidr})`).join(', ') || null,
    },
    {
      name: t('wlMonitoringRow'),
      hit: (feeds.officialWhitelistInfra || []).some((m) => m.category === 'monitoring'),
      extra: (feeds.officialWhitelistInfra || []).filter((m) => m.category === 'monitoring').map((m) => `${m.name} (${m.cidr})`).join(', ') || null,
    },
    {
      name: t('wlCrawlerRow'),
      hit: Boolean(feeds.verifiedCrawler?.listed),
      extra: feeds.verifiedCrawler?.listed ? `${feeds.verifiedCrawler.bot} (${feeds.verifiedCrawler.cidr})` : null,
    },
    {
      name: t('wlPublicDnsRow'),
      hit: (wl.matches || []).some((m) => m.category === 'public_dns'),
      extra: (wl.matches || []).find((m) => m.category === 'public_dns')?.detail || null,
    },
  ];

  const feedHitCount = feedRows.filter((f) => f.hit && !f.infoOnly).length;

  return (
    <div className="content-stack">
      {/* Top Threat Summary Banner */}
      <div
        className={`alert-box ${
          abuse.isAttackSource || dnsbl.listedCount >= 2
            ? 'alert-danger'
            : abuse.isAbuser || dnsbl.listedCount === 1 || feedHitCount > 0 || (shodan?.cves?.length || 0) > 0
              ? 'alert-warn'
              : 'alert-ok'
        }`}
      >
        {abuse.isAttackSource ? (
          <Flame size={19} style={{ flexShrink: 0, marginTop: 2 }} />
        ) : abuse.isAbuser || dnsbl.listedCount > 0 || feedHitCount > 0 ? (
          <ShieldAlert size={19} style={{ flexShrink: 0, marginTop: 2 }} />
        ) : (
          <ShieldCheck size={19} style={{ flexShrink: 0, marginTop: 2 }} />
        )}
        <div style={{ flex: 1 }}>
          <strong>
            {abuse.isAttackSource
              ? t('abBannerAttack')
              : abuse.isAbuser || dnsbl.listedCount > 0
                ? t('abBannerAbuse')
                : feedHitCount > 0
                  ? t('abBannerAnonFeed')
                  : t('abBannerClean')}
          </strong>
          {(abuse.attackEvidence.length > 0 || abuse.abuseEvidence.length > 0) && (
            <ul style={{ margin: '8px 0 0 18px', padding: 0, fontSize: 12.5 }}>
              {[...abuse.attackEvidence, ...abuse.abuseEvidence].map((item, idx) => (
                <li key={idx} style={{ marginBottom: 3 }}>{item}</li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Official Whitelist & Trust-List Verification Panel */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <ShieldCheck size={17} color={wl.isWhitelisted ? 'var(--emerald)' : 'var(--accent)'} />
              {t('wlPanelTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 2 }}>
              {t('wlPanelSub')}
            </div>
          </div>
          <span className={`tab-badge ${wl.isWhitelisted ? 'badge-ok' : 'badge-neutral'}`}>
            {wl.isWhitelisted ? t('wlBadgeVerified', { count: wl.matchCount }) : t('wlBadgeNotListed')}
          </span>
        </div>
        <div className="leak-list">
          {wlRows.map((row) => (
            <div key={row.name} className="leak-row">
              <div>
                <span style={{ fontWeight: 500 }}>{row.name}</span>
                {row.extra && (
                  <span className="mono" style={{ marginLeft: 8, fontSize: 11.5, color: row.hit ? 'var(--emerald)' : 'var(--text-muted)' }}>
                    {row.extra}
                  </span>
                )}
              </div>
              <span className={`tab-badge ${row.hit ? 'badge-ok' : 'badge-neutral'}`}>
                {row.hit ? t('wlHitBadge') : t('wlMissBadge')}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* 32-Feed Threat Matrix + /24 Subnet Contamination */}
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                <Flame size={17} color={feedHitCount > 0 ? 'var(--crimson)' : 'var(--accent)'} />
                {t('abFeedsTitle')}
              </h3>
              <div className="panel-subtitle" style={{ marginTop: 2 }}>
                {t('abFeedsSub', { count: (feeds.feedStats?.totalEntries || 0).toLocaleString() })}
              </div>
            </div>
            <span className={`tab-badge ${feedHitCount > 0 ? 'badge-danger' : 'badge-ok'}`}>
              {t('abFeedsHit', { hits: feedHitCount })}
            </span>
          </div>
          <div className="leak-list">
            {feedRows.map((row) => (
              <div key={row.name} className="leak-row">
                <div>
                  <span style={{ fontWeight: 500 }}>{row.name}</span>
                  {row.extra && (
                    <span className="mono" style={{ marginLeft: 8, fontSize: 11.5, color: row.infoOnly ? 'var(--accent)' : 'var(--crimson)' }}>
                      {row.extra}
                    </span>
                  )}
                </div>
                <span className={`tab-badge ${row.hit ? (row.infoOnly ? 'badge-info' : 'badge-danger') : 'badge-ok'}`}>
                  {row.hit ? (row.infoOnly ? t('abDnsblAttribute') : t('abHitBadge')) : t('abCleanBadge')}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Same /24 C-Class Subnet Contamination */}
        <div className="panel">
          <div className="panel-header">
            <div>
              <h3 className="panel-title">
                <Network size={17} color={subnetContamination?.pollutedNeighbors >= 3 ? 'var(--amber)' : 'var(--accent)'} />
                {t('abSubnetTitle')}
              </h3>
              <div className="panel-subtitle" style={{ marginTop: 2 }}>{t('abSubnetSub')}</div>
            </div>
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
              {t('abSubnetCount', { count: subnetContamination?.pollutedNeighbors ?? 0 })}
            </span>
          </div>

          {subnetContamination && (
            <>
              <div
                className={`alert-box ${
                  subnetContamination.level === 'clean'
                    ? 'alert-ok'
                    : subnetContamination.level === 'low'
                      ? 'alert-info'
                      : subnetContamination.level === 'medium'
                        ? 'alert-warn'
                        : 'alert-danger'
                }`}
                style={{ marginBottom: 14 }}
              >
                <div>
                  <strong>{subnetContamination.label}</strong>
                  <div style={{ fontSize: 12, marginTop: 3 }}>{subnetContamination.detail}</div>
                </div>
              </div>

              <div className="kv-grid" style={{ marginTop: 0, marginBottom: 14 }}>
                <div className="kv-item">
                  <span className="kv-label">{t('abSubnetCidr')}</span>
                  <span className="kv-value mono">{subnetContamination.cidr24 || '-'}</span>
                </div>
                <div className="kv-item">
                  <span className="kv-label">{t('abSubnetBreakdown')}</span>
                  <span className="kv-value mono">
                    {t('abSubnetBreakdownVal', {
                      atk: subnetContamination.attackNeighbors,
                      tor: subnetContamination.torNeighbors,
                    })}
                    {(subnetContamination.vpnNeighbors > 0 || subnetContamination.proxyNeighbors > 0)
                      ? ` · VPN ${subnetContamination.vpnNeighbors || 0} · Proxy ${subnetContamination.proxyNeighbors || 0}`
                      : ''}
                  </span>
                </div>
              </div>

              {subnetContamination.sampleNeighbors?.length > 0 && (
                <div>
                  <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8 }}>
                    {t('abSubnetSamples')}
                  </div>
                  <div className="leak-list">
                    {subnetContamination.sampleNeighbors.map((n) => (
                      <div
                        key={n.ip}
                        className="leak-row"
                        style={{ cursor: onSelectIp ? 'pointer' : 'default' }}
                        onClick={() => onSelectIp && onSelectIp(n.ip)}
                      >
                        <span className="mono" style={{ fontWeight: 600, color: 'var(--accent)' }}>
                          {n.ip}
                        </span>
                        <div className="chip-wrap" style={{ gap: 5 }}>
                          {n.feeds.map((tag) => (
                            <span key={tag} className={`tab-badge ${tag === 'Tor' ? 'badge-violet' : 'badge-danger'}`}>
                              {tag}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* SANS ISC + StopForumSpam */}
      <div className="grid-2">
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <Radar size={17} color={sans?.attacks > 0 || sans?.count > 0 ? 'var(--crimson)' : 'var(--accent)'} />
              {t('abSansTitle')}
            </h3>
          </div>
          {sans ? (
            <div className="leak-list">
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>{t('abSansPackets')}</span>
                <span className="mono" style={{ fontWeight: 700, color: sans.count > 0 ? 'var(--crimson)' : 'var(--emerald)' }}>
                  {sans.count}
                </span>
              </div>
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>{t('abSansTargets')}</span>
                <span className="mono" style={{ fontWeight: 700, color: sans.attacks > 0 ? 'var(--crimson)' : 'var(--emerald)' }}>
                  {sans.attacks}
                </span>
              </div>
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>{t('abSansDates')}</span>
                <span className="mono" style={{ fontSize: 12 }}>
                  {sans.firstSeen || '-'} / {sans.lastSeen || '-'}
                </span>
              </div>
            </div>
          ) : (
            <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>-</div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              <AlertOctagon size={17} color={sfs?.appears ? 'var(--amber)' : 'var(--accent)'} />
              {t('abSfsTitle')}
            </h3>
          </div>
          {sfs ? (
            <div className="leak-list">
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>{t('abSfsStatus')}</span>
                <span className={`tab-badge ${sfs.appears ? 'badge-danger' : 'badge-ok'}`}>
                  {sfs.appears ? t('abSfsListed') : t('abSfsClean')}
                </span>
              </div>
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>{t('abSfsFreq')}</span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {sfs.frequency} · {sfs.confidence.toFixed(1)}%
                </span>
              </div>
              <div className="leak-row">
                <span style={{ color: 'var(--text-muted)' }}>{t('abSfsLast')}</span>
                <span className="mono" style={{ fontSize: 12 }}>{sfs.lastSeen || '-'}</span>
              </div>
            </div>
          ) : (
            <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>-</div>
          )}
        </div>
      </div>

      {/* Shodan InternetDB */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">
            <Terminal size={17} color="var(--accent)" />
            {t('abShodanTitle')}
          </h3>
          {shodan ? (
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <span className="tab-badge badge-info">{t('abPortsCount', { count: shodan.ports.length })}</span>
              <span className={`tab-badge ${shodan.cves.length > 0 ? 'badge-danger' : 'badge-ok'}`}>
                {t('abCveCount', { count: shodan.cves.length })}
              </span>
            </div>
          ) : (
            <span className="tab-badge badge-neutral">{t('abIpv4Only')}</span>
          )}
        </div>

        {shodan ? (
          <div className="grid-2">
            <div>
              <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8 }}>
                {t('abPortsLabel')}
              </div>
              {shodan.ports.length > 0 ? (
                <div className="chip-wrap">
                  {shodan.ports.map((p) => (
                    <span key={p.port} className={`port-chip ${p.risky ? 'risky' : ''}`}>
                      <strong>{p.port}</strong>
                      <span style={{ opacity: 0.8 }}>{p.service}</span>
                    </span>
                  ))}
                </div>
              ) : (
                <div className="alert-box alert-ok" style={{ padding: '9px 12px' }}>
                  <CheckCircle2 size={15} />
                  <span>{t('abPortsNone')}</span>
                </div>
              )}

              {shodan.tags.length > 0 && (
                <div style={{ marginTop: 14 }}>
                  <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8 }}>
                    {t('abTagsLabel')}
                  </div>
                  <div className="chip-wrap">
                    {shodan.tags.map((tag) => {
                      const danger = ['compromised', 'malware', 'botnet', 'honeypot', 'self-signed', 'eol-os'].includes(tag);
                      return (
                        <span key={tag} className={`tag ${danger ? 'tag-danger' : 'tag-info'}`}>
                          #{tag}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            <div>
              <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 8 }}>
                {t('abCveLabel')}
              </div>
              {shodan.cves.length > 0 ? (
                <div className="chip-wrap">
                  {shodan.cves.slice(0, 32).map((cve) => (
                    <a
                      key={cve}
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`}
                      target="_blank"
                      rel="noreferrer"
                      className="cve-chip"
                    >
                      <Bug size={12} />
                      {cve}
                      <ExternalLink size={11} />
                    </a>
                  ))}
                  {shodan.cves.length > 32 && (
                    <span className="tab-badge badge-danger">+{shodan.cves.length - 32}</span>
                  )}
                </div>
              ) : (
                <div className="alert-box alert-ok" style={{ padding: '9px 12px' }}>
                  <CheckCircle2 size={15} />
                  <span>{t('abCveNone')}</span>
                </div>
              )}

              {shodan.cpes.length > 0 && (
                <div style={{ marginTop: 14 }}>
                  <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 6 }}>
                    {t('abCpeLabel')}
                  </div>
                  <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)', display: 'flex', flexDirection: 'column', gap: 3 }}>
                    {shodan.cpes.slice(0, 6).map((cpe) => (
                      <span key={cpe}>{cpe}</span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        ) : (
          <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{t('abIpv4Only')}</div>
        )}
      </div>

      {/* Optional Pro API */}
      {hasProData ? (
        <div className="grid-3">
          {abuse.abuseIpdb && (
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">AbuseIPDB (Pro)</h3>
                <span className={`tab-badge ${abuse.abuseIpdb.confidenceScore >= 25 ? 'badge-danger' : 'badge-ok'}`}>
                  {abuse.abuseIpdb.confidenceScore}%
                </span>
              </div>
              <div className="leak-list">
                <div className="leak-row"><span>Reports (90d)</span><strong className="mono">{abuse.abuseIpdb.totalReports}</strong></div>
                <div className="leak-row"><span>Reporters</span><strong className="mono">{abuse.abuseIpdb.numDistinctUsers}</strong></div>
                <div className="leak-row"><span>Usage</span><span>{abuse.abuseIpdb.usageType || '-'}</span></div>
              </div>
            </div>
          )}
          {abuse.ipqs && (
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">IPQualityScore (Pro)</h3>
                <span className={`tab-badge ${(abuse.ipqs.fraudScore || 0) >= 75 ? 'badge-danger' : 'badge-ok'}`}>
                  {abuse.ipqs.fraudScore ?? '-'}
                </span>
              </div>
              <div className="leak-list">
                <div className="leak-row"><span>Recent Abuse</span><strong>{abuse.ipqs.recentAbuse ? t('yes') : t('no')}</strong></div>
                <div className="leak-row"><span>Bot</span><strong>{abuse.ipqs.botStatus ? t('yes') : t('no')}</strong></div>
                <div className="leak-row"><span>Type</span><span>{abuse.ipqs.connectionType || '-'}</span></div>
              </div>
            </div>
          )}
          {abuse.virusTotal && (
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">VirusTotal (Pro)</h3>
                <span className={`tab-badge ${(abuse.virusTotal.stats?.malicious || 0) > 0 ? 'badge-danger' : 'badge-ok'}`}>
                  {abuse.virusTotal.stats?.malicious || 0} / {abuse.virusTotal.stats?.suspicious || 0}
                </span>
              </div>
              <div className="leak-list">
                <div className="leak-row"><span>Reputation</span><strong className="mono">{abuse.virusTotal.reputation}</strong></div>
                <div className="leak-row"><span>Harmless</span><strong className="mono">{abuse.virusTotal.stats?.harmless || 0}</strong></div>
              </div>
            </div>
          )}
        </div>
      ) : null}

      {/* 13-Source DNSBL Table */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <ServerCrash size={17} color={dnsbl.listedCount > 0 ? 'var(--crimson)' : 'var(--accent)'} />
              {t('abDnsblTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 2 }}>
              {t('abDnsblSub', { total: dnsbl.totalChecked, hits: dnsbl.listedCount })}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {[
              ['all', `${t('all')} (${dnsbl.results.length})`],
              ['listed', `${t('onlyHits')} (${dnsbl.listedCount})`],
              ...(noticeCount > 0 ? [['notices', `${t('abFilterNotices')} (${noticeCount})`]] : []),
              ['attack', t('abFilterAttack')],
              ['abuse', t('abFilterAbuse')],
            ].map(([val, label]) => (
              <button
                key={val}
                type="button"
                className="pill-btn"
                onClick={() => setDnsblFilter(val)}
                style={
                  dnsblFilter === val
                    ? { borderColor: 'var(--accent)', color: 'var(--accent)', fontWeight: 600 }
                    : undefined
                }
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="data-table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t('abColName')}</th>
                <th>{t('abColCat')}</th>
                <th>{t('abColStatus')}</th>
                <th>{t('abColDetail')}</th>
                <th>{t('abColLatency')}</th>
              </tr>
            </thead>
            <tbody>
              {filteredDnsbl.length > 0 ? (
                filteredDnsbl.map((item) => (
                  <tr key={item.zone}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{item.name}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{item.zone}</div>
                    </td>
                    <td>
                      <span className="tab-badge badge-neutral">{getDnsblCategory(item.category, item.categoryLabel)}</span>
                    </td>
                    <td>
                      {item.status === 'listed' ? (
                        <span className="tab-badge badge-danger">{t('abDnsblListed')}</span>
                      ) : item.status === 'suspicious' ? (
                        <span className="tab-badge badge-warn">{t('abDnsblSuspicious')}</span>
                      ) : item.status === 'attribute' ? (
                        <span className="tab-badge badge-info">{t('abDnsblAttribute')}</span>
                      ) : item.status === 'unknown_code' ? (
                        <span className="tab-badge badge-neutral">{t('abDnsblUnknown')}</span>
                      ) : item.status === 'clean' ? (
                        <span className="tab-badge badge-ok">{t('abDnsblClean')}</span>
                      ) : item.status === 'skipped' ? (
                        <span className="tab-badge badge-neutral">{t('skipped')}</span>
                      ) : item.status === 'query_error' ? (
                        <span className="tab-badge badge-warn">{t('abDnsblQueryError')}</span>
                      ) : (
                        <span className="tab-badge badge-warn">{t('abDnsblTimeout')}</span>
                      )}
                    </td>
                    <td style={{ maxWidth: 360 }}>
                      {(item.rawCodes?.length || item.codes?.length) > 0 ? (
                        <div>
                          <span
                            className="mono"
                            style={{
                              color:
                                item.status === 'listed'
                                  ? 'var(--crimson)'
                                  : item.status === 'suspicious' || item.status === 'query_error'
                                    ? 'var(--amber)'
                                    : item.status === 'attribute'
                                      ? 'var(--accent)'
                                      : 'var(--text-secondary)',
                              fontWeight: 600,
                            }}
                          >
                            {(item.rawCodes || item.codes).join(', ')}
                          </span>
                          {Array.isArray(item.codeDetails) && item.codeDetails.length > 0 ? (
                            <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginTop: 2 }}>
                              {item.codeDetails.map((d) => formatCodeDetail(d)).filter(Boolean).join(' · ')}
                            </div>
                          ) : item.reason ? (
                            <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginTop: 2 }}>{item.reason}</div>
                          ) : null}
                          {item.txtRecord && (
                            <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 2 }}>
                              TXT: {item.txtRecord}
                            </div>
                          )}
                        </div>
                      ) : item.status === 'query_error' || item.status === 'timeout' ? (
                        <div>
                          <span className="mono" style={{ color: 'var(--amber)', fontWeight: 600, fontSize: 12 }}>
                            {item.dnsStatus || (item.status === 'timeout' ? 'TIMEOUT' : 'QUERY_ERROR')}
                          </span>
                          {item.reason && (
                            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>{item.reason}</div>
                          )}
                        </div>
                      ) : (
                        <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                          {item.dnsStatus ? `${item.dnsStatus} · ${item.zone}` : item.zone}
                        </span>
                      )}
                    </td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>{item.latencyMs} ms</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}>
                    {t('abDnsblEmpty')}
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
