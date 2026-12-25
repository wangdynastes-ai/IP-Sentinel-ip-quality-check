import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyIpType, evaluateAnonymity } from '../server/services/analyzer.js';

test('Official NordVPN, IVPN, and Mullvad live feed matches trigger 99% confirmed VPN', () => {
  const nord = evaluateAnonymity({
    ip: '89.35.28.131',
    asn: 'AS212238',
    ipType: { isDatacenter: true },
    feedsRes: { nordVpn: { listed: true, hostname: 'uk765.nordvpn.com', provider: 'NordVPN' } },
  });
  assert.equal(nord.isVpn, true);
  assert.equal(nord.isAnonymous, true);
  assert.equal(nord.confidence, 99);
  assert.match(nord.vpnProvider, /NordVPN.*uk765\.nordvpn\.com/);

  const ivpn = evaluateAnonymity({
    ip: '149.22.83.100',
    asn: 'AS9009',
    ipType: { isDatacenter: true },
    feedsRes: { ivpn: { listed: true, hostname: 'ar.wg.ivpn.net', provider: 'IVPN' } },
  });
  assert.equal(ivpn.isVpn, true);
  assert.equal(ivpn.confidence, 99);
  assert.match(ivpn.vpnProvider, /IVPN.*ar\.wg\.ivpn\.net/);
});

test('Cloudflare WARP (104.28.x.x and 2a09:bac0::/29) is caught as VPN, while Cloudflare CDN (104.16.x.x) stays clean CDN', () => {
  const warpType = classifyIpType({ ip: '104.28.15.42', asn: 'AS13335', orgText: 'Cloudflare, Inc.' });
  assert.equal(warpType.code, 'datacenter');
  assert.equal(warpType.isWarp, true);
  assert.equal(warpType.isCdn, false);

  const warpAnon = evaluateAnonymity({ ip: '104.28.15.42', asn: 'AS13335', ipType: warpType });
  assert.equal(warpAnon.isVpn, true);
  assert.equal(warpAnon.vpnProvider, 'Cloudflare WARP');
  assert.equal(warpAnon.confidence, 96);

  const warpV6Type = classifyIpType({ ip: '2a09:bac5:1234::1', asn: 'AS13335', orgText: 'Cloudflare, Inc.' });
  const warpV6Anon = evaluateAnonymity({ ip: '2a09:bac5:1234::1', asn: 'AS13335', ipType: warpV6Type });
  assert.equal(warpV6Anon.isVpn, true);
  assert.equal(warpV6Anon.vpnProvider, 'Cloudflare WARP');

  const cdnType = classifyIpType({ ip: '104.16.132.229', asn: 'AS13335', orgText: 'Cloudflare, Inc.' });
  assert.equal(cdnType.code, 'cdn');
  const cdnAnon = evaluateAnonymity({ ip: '104.16.132.229', asn: 'AS13335', ipType: cdnType, ipApi: { proxy: true } });
  assert.equal(cdnAnon.isVpn, false);
  assert.equal(cdnAnon.isProxy, false);
  assert.equal(cdnAnon.isAnonymous, false);
});

test('Enterprise SASE / Commercial Proxy ASNs (Zscaler, Bright Data, AEZA, Stark) are immediately confirmed as VPN/Proxy', () => {
  for (const asn of ['AS62044', 'AS398324', 'AS210644', 'AS44477', 'AS209103']) {
    const res = evaluateAnonymity({ ip: '198.51.100.10', asn, ipType: { isDatacenter: true } });
    assert.equal(res.isVpn, true, `${asn} should be confirmed VPN/Proxy`);
    assert.equal(res.confidence, 96);
  }
});

test('Strict stealth VPS / airport proxy escalation promotes high-signal VPS nodes directly to isProxy', () => {
  // Linode VPS with default PTR + 443-only HTTPS (VLESS-Reality / Trojan pattern) -> 26 + 16 + 22 = 64; add unverified FCrDNS or broadcast -> >= 65
  const realityNode = evaluateAnonymity({
    ip: '198.51.100.205',
    asn: 'AS63949',
    ptr: '198-51-100-205.ip.linodeusercontent.com',
    fcrdnsVerified: false,
    ipType: { isDatacenter: true, ispStructure: { code: 'pure_idc' } },
    nativeCheck: { status: 'broadcast', regCountry: 'US', geoCountry: 'JP' },
    openPorts: [{ port: 22 }, { port: 443 }],
  });
  assert.equal(realityNode.tunnelEscalated, true);
  assert.equal(realityNode.isProxy, true);
  assert.equal(realityNode.isAnonymous, true);
  assert.equal(realityNode.proxyType, 'VPS Proxy / Tunnel');
  assert.ok(realityNode.confidence >= 74);

  // BandwagonHost / DMIT / M247 airport VPS with 3x-ui panel port 54321 or stealth high port
  const airportNode = evaluateAnonymity({
    ip: '45.62.100.20',
    asn: 'AS25820',
    ptr: null,
    ipType: { isDatacenter: true, ispStructure: { code: 'pure_idc' } },
    openPorts: [{ port: 22 }, { port: 54321, tunnel: true }],
  });
  assert.equal(airportNode.tunnelEscalated, true);
  assert.equal(airportNode.isProxy, true);
  assert.ok(airportNode.tunnelScore >= 80);

  // Stealth custom high port (>= 10000) without HTTP 80 on Vultr
  const highPortNode = evaluateAnonymity({
    ip: '45.77.12.34',
    asn: 'AS20473',
    ptr: null,
    ipType: { isDatacenter: true, ispStructure: { code: 'pure_idc' } },
    openPorts: [{ port: 22 }, { port: 23456 }],
  });
  assert.equal(highPortNode.tunnelEscalated, true);
  assert.equal(highPortNode.isProxy, true);
});

test('VLESS-Reality CDN-TLS spoof on Linode VPS (Shodan tags cloud+pqc+cdn) is NOT misclassified as CDN and is strictly escalated as VPS Proxy', () => {
  const linodeType = classifyIpType({
    ip: '198.51.100.205',
    asn: 'AS63949',
    ptr: '198-51-100-205.ip.linodeusercontent.com',
    orgText: 'Akamai Technologies, Inc.',
    ipApi: { hosting: true, asname: 'AKAMAI-LINODE-AP' },
    shodan: { ports: [22, 443], tags: ['cloud', 'pqc', 'cdn'] },
  });
  assert.equal(linodeType.code, 'datacenter');
  assert.equal(linodeType.isCdn, false);
  assert.equal(linodeType.isDatacenter, true);

  const linodeAnon = evaluateAnonymity({
    ip: '198.51.100.205',
    asn: 'AS63949',
    ptr: '198-51-100-205.ip.linodeusercontent.com',
    fcrdnsVerified: true,
    ipType: linodeType,
    nativeCheck: { status: 'native', regCountry: 'US', geoCountry: 'US' },
    openPorts: [{ port: 22 }, { port: 443 }],
    shodanTags: ['cloud', 'pqc', 'cdn'],
  });
  assert.equal(linodeAnon.tunnelEscalated, true);
  assert.equal(linodeAnon.isProxy, true);
  assert.equal(linodeAnon.isAnonymous, true);
  assert.ok(linodeAnon.tunnelScore >= 90);
  assert.ok(linodeAnon.confidence >= 90);
  assert.ok(linodeAnon.evidence.some((e) => e.includes('VLESS-Reality')));
});

test('Same /24 commercial VPN exit subnet and residential proxy farms are caught strictly', () => {
  const vpnSubnet = evaluateAnonymity({
    ip: '89.35.28.132',
    asn: 'AS9009',
    ipType: { isDatacenter: true },
    feedsRes: { subnetContamination: { vpnNeighbors: 3, proxyNeighbors: 0, pollutedNeighbors: 0 } },
  });
  assert.equal(vpnSubnet.isVpn, true);
  assert.equal(vpnSubnet.confidence, 90);

  const resFarm = evaluateAnonymity({
    ip: '73.15.22.10',
    asn: 'AS7922',
    ipType: { isResidential: true },
    feedsRes: { subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 4, pollutedNeighbors: 0 } },
  });
  assert.equal(resFarm.isResidentialProxy, true);
  assert.equal(resFarm.isProxy, true);
  assert.equal(resFarm.confidence, 90);

  const resFarmWarn = evaluateAnonymity({
    ip: '73.15.22.11',
    asn: 'AS7922',
    ipType: { isResidential: true },
    feedsRes: { subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 1, pollutedNeighbors: 0 } },
  });
  assert.equal(resFarmWarn.tunnelSuspected, true);
  assert.equal(resFarmWarn.isAnonymous, true);
});

test('Anti-false-positive boundaries: clean residential ISP, Public DNS (8.8.8.8), and legitimate production cloud website stay clean', () => {
  // Clean home residential ISP
  const home = evaluateAnonymity({
    ip: '73.15.22.10',
    asn: 'AS7922',
    ptr: 'c-73-15-22-10.hsd1.ca.comcast.net',
    ipType: { isResidential: true },
    feedsRes: { subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 0, pollutedNeighbors: 0 } },
  });
  assert.equal(home.isAnonymous, false);
  assert.equal(home.confidence, 0);

  // Public DNS 8.8.8.8 even with noisy ipApi.proxy=true
  const googleDnsType = classifyIpType({ ip: '8.8.8.8', asn: 'AS15169', ptr: 'dns.google' });
  const googleDns = evaluateAnonymity({
    ip: '8.8.8.8',
    asn: 'AS15169',
    ptr: 'dns.google',
    ipType: googleDnsType,
    ipApi: { proxy: true },
    openPorts: [{ port: 53 }, { port: 443 }],
  });
  assert.equal(googleDns.isAnonymous, false);
  assert.equal(googleDns.confidence, 0);

  // Legitimate production web server on DigitalOcean with verified custom domain FCrDNS + 80/443 + clean /24
  const legitSite = evaluateAnonymity({
    ip: '159.65.10.20',
    asn: 'AS14061',
    ptr: 'web01.acme-corp.com',
    fcrdnsVerified: true,
    ipType: { isDatacenter: true, ispStructure: { code: 'pure_idc' } },
    nativeCheck: { status: 'native', regCountry: 'US', geoCountry: 'US' },
    openPorts: [{ port: 80 }, { port: 443 }],
    feedsRes: { subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 0, pollutedNeighbors: 0 } },
  });
  assert.equal(legitSite.isProxy, false);
  assert.equal(legitSite.tunnelSuspected, false);
  assert.equal(legitSite.isAnonymous, false);
});

test('Unlisted IP with 0 feed hits, 0 DNSBL hits, and 0 Shodan ports is caught via X4BNet DC + IP broker + /24 prefix + fake-residential mismatch', () => {
  // Brand-new unlisted "fake residential" proxy hosted on a brokered/leased /24 datacenter range with 0 open ports
  const fakeResType = classifyIpType({
    ip: '198.51.100.77',
    asn: 'AS399991',
    ptr: 'home-dsl-77.leasednet.io',
    orgText: 'Global Layer Hosting B.V.',
    ipApi: { hosting: false, proxy: false },
    rdap: { status: 'SUB-ALLOCATED PA', org: 'IPXO Leased Block', descr: ['Leased via IPXO'] },
    feedsRes: { x4bnetDc: { listed: true, cidr: '198.51.100.0/24' } },
  });
  assert.equal(fakeResType.code, 'datacenter');
  assert.equal(fakeResType.residentialSpoofed, true);

  const unlistedAnon = evaluateAnonymity({
    ip: '198.51.100.77',
    asn: 'AS399991',
    ptr: 'home-dsl-77.leasednet.io',
    prefix: '198.51.100.0/24',
    rdap: { status: 'SUB-ALLOCATED PA', org: 'IPXO Leased Block', descr: ['Leased via IPXO'] },
    ipType: fakeResType,
    nativeCheck: { status: 'broadcast', regCountry: 'GB', geoCountry: 'US' },
    ipApi: { hosting: false, proxy: false },
    feedsRes: { x4bnetDc: { listed: true, cidr: '198.51.100.0/24' } },
    openPorts: [],
    shodanTags: [],
  });
  assert.equal(unlistedAnon.tunnelEscalated, true);
  assert.equal(unlistedAnon.isProxy, true);
  assert.equal(unlistedAnon.isAnonymous, true);
  assert.equal(unlistedAnon.proxyType, 'Fake Residential / VPS Proxy');
  assert.ok(unlistedAnon.confidence >= 80);

  // Unlisted IP flagged independently by IPQuery risk engine
  const ipqAnon = evaluateAnonymity({
    ip: '198.51.100.12',
    asn: 'AS399992',
    ipType: { isDatacenter: true },
    ipQuery: { risk: { is_vpn: true, is_proxy: false, is_tor: false, risk_score: 85 } },
  });
  assert.equal(ipqAnon.isVpn, true);
  assert.equal(ipqAnon.isAnonymous, true);
  assert.ok(ipqAnon.evidence.includes('IPQuery VPN flag'));
});

test('Unknown fragmented stub ASN with proxy-heavy upstream is unmasked via RIPEstat BGP topology heuristics', () => {
  const topo = {
    asn: 'AS399912',
    v4PrefixCount: 12,
    v6PrefixCount: 0,
    v4TotalIps: 3072,
    slash24Count: 11,
    slash24Ratio: 92,
    leftNeighbours: 2,
    rightNeighbours: 0,
    upstreamAsns: ['AS9009', 'AS62240'],
    profile: 'fragmented_stub',
  };
  const stubType = classifyIpType({
    ip: '198.51.100.160',
    asn: 'AS399912',
    ptr: null,
    orgText: 'Obscure Net Ltd',
    ipApi: { hosting: false, proxy: false },
    asnTopology: topo,
  });
  const res = evaluateAnonymity({
    ip: '198.51.100.160',
    asn: 'AS399912',
    ptr: null,
    prefix: '198.51.100.0/24',
    asnTopology: topo,
    ipType: stubType,
    nativeCheck: { status: 'native', regCountry: 'NL', geoCountry: 'NL' },
    ipApi: { hosting: false, proxy: false },
    openPorts: [],
    shodanTags: [],
  });
  // 12 (dc) + 22 (fragmented_stub) + 18 (proxy-heavy upstream) + 8 (small /24) + 10 (missing PTR) = 70 -> escalated!
  assert.equal(res.tunnelEscalated, true);
  assert.equal(res.isProxy, true);
  assert.equal(res.proxyRiskLevel, 'high');
  assert.ok(res.tunnelScore >= 65);
  assert.ok(res.evidence.some((e) => e.includes('fragmented stub ASN')));
});

test('Single-Weak-Signal Guard downgrades isolated ipApi.proxy=true on verified residential ISP, while keeping corroborated or datacenter proxies strict', () => {
  // 1. Clean Comcast residential ISP with ONLY noisy ipApi.proxy=true and 0 corroborating signals -> downgraded to moderate suspected
  const isolatedRes = evaluateAnonymity({
    ip: '73.15.22.10',
    asn: 'AS7922',
    ptr: 'c-73-15-22-10.hsd1.ca.comcast.net',
    ipType: { isResidential: true, isDatacenter: false, residentialSpoofed: false },
    ipApi: { proxy: true, hosting: false },
    feedsRes: { subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 0, pollutedNeighbors: 0 } },
  });
  assert.equal(isolatedRes.singleWeakSignalGuard, true);
  assert.equal(isolatedRes.isProxy, false);
  assert.equal(isolatedRes.tunnelSuspected, true);
  assert.equal(isolatedRes.proxyRiskLevel, 'moderate');
  assert.equal(isolatedRes.confidence, 46);

  // 2. Same residential ISP when corroborated by even 1 proxy neighbor in same /24 -> stays strict isProxy + isResidentialProxy
  const corroboratedRes = evaluateAnonymity({
    ip: '73.15.22.10',
    asn: 'AS7922',
    ptr: 'c-73-15-22-10.hsd1.ca.comcast.net',
    ipType: { isResidential: true, isDatacenter: false, residentialSpoofed: false },
    ipApi: { proxy: true, hosting: false },
    feedsRes: { subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 1, pollutedNeighbors: 0 } },
  });
  assert.equal(corroboratedRes.singleWeakSignalGuard, false);
  assert.equal(corroboratedRes.isProxy, true);
  assert.equal(corroboratedRes.isResidentialProxy, true);
  assert.equal(corroboratedRes.proxyRiskLevel, 'high');

  // 3. Datacenter host with ipApi.proxy=true is NEVER granted the residential weak-signal guard -> stays strict isProxy
  const dcProxy = evaluateAnonymity({
    ip: '198.51.100.50',
    asn: 'AS14061',
    ipType: { isResidential: false, isDatacenter: true, residentialSpoofed: false },
    ipApi: { proxy: true, hosting: true },
  });
  assert.equal(dcProxy.singleWeakSignalGuard, false);
  assert.equal(dcProxy.isProxy, true);
  assert.equal(dcProxy.proxyRiskLevel, 'high');
});

test('Verified Official Crawler is exempt from false proxy flags, while Tor Full Network Relay is detected at 97% confidence', () => {
  const botType = classifyIpType({
    ip: '66.249.66.1',
    asn: 'AS15169',
    ptr: 'crawl-66-249-66-1.googlebot.com',
    feedsRes: { verifiedCrawler: { listed: true, bot: 'Googlebot', cidr: '66.249.64.0/19' } },
  });
  const botAnon = evaluateAnonymity({
    ip: '66.249.66.1',
    asn: 'AS15169',
    ipType: botType,
    ipApi: { proxy: true, hosting: true },
  });
  assert.equal(botAnon.isAnonymous, false);
  assert.equal(botAnon.proxyRiskLevel, 'low');

  const torRelay = evaluateAnonymity({
    ip: '198.51.100.200',
    asn: 'AS24940',
    ipType: { isDatacenter: true },
    feedsRes: { torExitListed: false, torRelayListed: true },
  });
  assert.equal(torRelay.isTor, true);
  assert.equal(torRelay.isAnonymous, true);
  assert.equal(torRelay.confidence, 97);
  assert.equal(torRelay.proxyRiskLevel, 'confirmed');
  assert.ok(torRelay.evidence.some((e) => e.includes('Tor Full Network Relay')));
});

test('Official Riseup VPN gateways and Tailscale DERP relays trigger 99% confirmed VPN/Relay detection', () => {
  const riseup = evaluateAnonymity({
    ip: '51.159.197.108',
    asn: 'AS12876',
    ipType: { isDatacenter: true },
    feedsRes: {
      riseupVpn: { listed: true, hostname: 'vpn02-par.riseup.net', provider: 'Riseup VPN', location: 'Paris' },
    },
  });
  assert.equal(riseup.isVpn, true);
  assert.equal(riseup.isAnonymous, true);
  assert.equal(riseup.confidence, 99);
  assert.equal(riseup.proxyRiskLevel, 'confirmed');
  assert.match(riseup.vpnProvider, /Riseup VPN/);

  const derp = evaluateAnonymity({
    ip: '199.38.181.104',
    asn: 'AS24940',
    ipType: { isDatacenter: true },
    feedsRes: {
      tailscaleDerp: { listed: true, hostname: 'derp1f.tailscale.com', provider: 'Tailscale DERP Relay', regionCode: 'nyc', regionName: 'New York City' },
    },
  });
  assert.equal(derp.isVpn, true);
  assert.equal(derp.isAnonymous, true);
  assert.equal(derp.confidence, 99);
  assert.equal(derp.proxyRiskLevel, 'confirmed');
  assert.match(derp.vpnProvider, /Tailscale DERP Relay.*New York City/);
});

test('Cloud-hosted CDN/anycast sites without PTR (Microsoft/LinkedIn edge, GitHub on Azure) are not mislabeled as tunnel proxies', () => {
  const microsoftEdge = evaluateAnonymity({
    ip: '13.107.42.14',
    asn: 'AS8068',
    ptr: null,
    prefix: '13.107.42.0/24',
    ipType: { isDatacenter: true, ispStructure: { code: 'pure_idc' } },
    ipApi: { hosting: true },
    feedsRes: {
      x4bnetDc: { listed: true, cidr: '13.104.0.0/14' },
      subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 0, pollutedNeighbors: 0 },
    },
    openPorts: [{ port: 80 }, { port: 443 }],
    shodanTags: ['cloud'],
    shodanHostnames: ['www.linkedin.com', 'afd-l-anycast.linkedin.com', 'static.licdn.com'],
    nativeCheck: { status: 'unknown' },
  });
  assert.equal(microsoftEdge.tunnelSuspected, false);
  assert.equal(microsoftEdge.isProxy, false);
  assert.equal(microsoftEdge.isAnonymous, false);

  const githubOnAzure = evaluateAnonymity({
    ip: '20.27.163.208',
    asn: 'AS8075',
    ptr: null,
    prefix: '20.27.163.0/24',
    ipType: { isDatacenter: true, ispStructure: { code: 'pure_idc' } },
    ipApi: { hosting: true },
    feedsRes: {
      x4bnetDc: { listed: true, cidr: '20.0.0.0/11' },
      subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 0, pollutedNeighbors: 0 },
    },
    openPorts: [{ port: 22 }, { port: 80 }, { port: 443 }],
    shodanTags: ['cloud', 'pqc'],
    shodanHostnames: ['www.github.com', 'github.com'],
    nativeCheck: { status: 'broadcast', regCountry: 'US', geoCountry: 'JP' },
  });
  assert.equal(githubOnAzure.tunnelSuspected, false);
  assert.equal(githubOnAzure.isProxy, false);

  // Bare cloud VPS with no ports / no PTR / clean /24 has too little evidence to be branded as a tunnel
  const bareVps = evaluateAnonymity({
    ip: '104.248.67.81',
    asn: 'AS14061',
    ptr: null,
    ipType: { isDatacenter: true, ispStructure: { code: 'pure_idc' } },
    feedsRes: { subnetContamination: { vpnNeighbors: 0, proxyNeighbors: 0, pollutedNeighbors: 0 } },
  });
  assert.equal(bareVps.tunnelSuspected, false);
  assert.equal(bareVps.isAnonymous, false);
});
