import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyIpType, checkSpecialIp } from '../server/services/analyzer.js';

test('8.8.8.8 is classified as Public DNS Resolver (Google Public DNS) with 99% confidence', () => {
  const res = classifyIpType({
    ip: '8.8.8.8',
    asn: 'AS15169',
    ptr: 'dns.google',
    orgText: 'Google LLC Google Public DNS',
    ipApi: { isp: 'Google LLC', org: 'Google Public DNS', as: 'AS15169 Google LLC', asname: 'GOOGLE', hosting: true, mobile: false },
    shodan: { ports: [53, 443], tags: [] },
  });
  assert.equal(res.code, 'public_dns');
  assert.equal(res.isPublicDns, true);
  assert.equal(res.isAnycast, true);
  assert.equal(res.isDatacenter, false);
  assert.equal(res.vendor, 'Google Public DNS');
  assert.equal(res.confidence, 99);
  assert.equal(res.ispStructure.code, 'public_dns_infra');
});

test('Major global and Chinese public DNS IPs (1.1.1.1, 9.9.9.9, 223.5.5.5, 114.114.114.114, A-Root, IPv6) resolve to public_dns', () => {
  const cases = [
    ['1.1.1.1', 'AS13335', 'one.one.one.one', 'Cloudflare Public DNS (1.1.1.1)'],
    ['9.9.9.9', 'AS19281', 'dns9.quad9.net', 'Quad9 Public DNS'],
    ['223.5.5.5', 'AS37963', 'public1.alidns.com', 'Alibaba Public DNS (AliDNS)'],
    ['114.114.114.114', 'AS137702', 'public1.114dns.com', '114DNS Public DNS'],
    ['2001:4860:4860::8888', 'AS15169', 'dns.google', 'Google Public DNS'],
    ['198.41.0.4', 'AS26415', 'a.root-servers.net', 'A-Root DNS Server (Verisign)'],
  ];

  for (const [ip, asn, ptr, expectedVendor] of cases) {
    const res = classifyIpType({ ip, asn, ptr, orgText: expectedVendor });
    assert.equal(res.code, 'public_dns', `${ip} should be public_dns`);
    assert.equal(res.isPublicDns, true);
    assert.equal(res.isDatacenter, false);
    assert.equal(res.vendor, expectedVendor);
  }
});

test('Cloudflare CDN edge (104.16.132.229) is distinguished as cdn rather than generic datacenter', () => {
  const res = classifyIpType({
    ip: '104.16.132.229',
    asn: 'AS13335',
    ptr: null,
    orgText: 'Cloudflare, Inc.',
    ipApi: { hosting: true },
  });
  assert.equal(res.code, 'cdn');
  assert.equal(res.isCdn, true);
  assert.equal(res.isAnycast, true);
  assert.equal(res.isDatacenter, false);
  assert.equal(res.vendor, 'Cloudflare CDN / Edge');
});

test('GitHub first-party infrastructure (140.82.121.4) is classified as platform', () => {
  const res = classifyIpType({
    ip: '140.82.121.4',
    asn: 'AS36459',
    ptr: 'lb-140-82-121-4-fra.github.com',
    orgText: 'GitHub, Inc.',
    ipApi: { hosting: true },
  });
  assert.equal(res.code, 'platform');
  assert.equal(res.isPlatform, true);
  assert.equal(res.isDatacenter, false);
  assert.equal(res.vendor, 'GitHub');
});

test('China Telecom IDC web server (180.101.50.188) is classified as carrier_idc datacenter, NOT mobile', () => {
  const res = classifyIpType({
    ip: '180.101.50.188',
    asn: 'AS134756',
    ptr: null,
    orgText: 'China Telecom Chinanet JS ChinaNet-NANJING-JISHAN-IDC',
    ipApi: {
      isp: 'China Telecom',
      org: 'Chinanet JS',
      as: 'AS134756 CHINANET Nanjing Jishan IDC network',
      asname: 'ChinaNet-NANJING-JISHAN-IDC',
      mobile: true,
      hosting: false,
    },
    shodan: { ports: [80, 443], hostnames: ['www.baidu.com.cn', 'baidu.com'], tags: ['mptcp'] },
  });
  assert.equal(res.code, 'datacenter');
  assert.equal(res.subType, 'carrier_idc');
  assert.equal(res.isMobile, false);
  assert.equal(res.isDatacenter, true);
});

test('Carrier authoritative nameserver (203.80.96.10 ns1o.ctihk.com) is classified as isp_infra, not home broadband', () => {
  const res = classifyIpType({
    ip: '203.80.96.10',
    asn: 'AS9269',
    ptr: 'ns1o.ctihk.com',
    orgText: 'Hong Kong Broadband Network Limited',
    ipApi: { hosting: false, mobile: false },
  });
  assert.equal(res.code, 'isp_infra');
  assert.equal(res.isIspInfra, true);
  assert.equal(res.isResidential, false);
});

test('Consumer residential broadband with SPFBL 127.0.0.4 attribute keeps residential classification and records benign signal', () => {
  const res = classifyIpType({
    ip: '73.15.22.10',
    asn: 'AS7922',
    ptr: 'c-73-15-22-10.hsd1.ca.comcast.net',
    orgText: 'Comcast Cable Communications',
    ipApi: { hosting: false, mobile: false, proxy: false },
    dnsbl: {
      results: [{ zone: 'dnsbl.spfbl.net', status: 'attribute', rawCodes: ['127.0.0.4'] }],
    },
  });
  assert.equal(res.code, 'residential');
  assert.equal(res.isResidential, true);
  assert.equal(res.ispStructure.code, 'dual_isp');
  assert.ok(res.signals.some((s) => s.includes('SPFBL 127.0.0.4')));
});

test('Linode VPS (cloud_vps), Mullvad VPN (vpn_hosting), and genuine cellular mobile are cleanly differentiated', () => {
  const vps = classifyIpType({
    ip: '198.51.100.205',
    asn: 'AS63949',
    ptr: '198-51-100-205.ip.linodeusercontent.com',
    orgText: 'Akamai Technologies, Inc.',
    ipApi: { hosting: true },
  });
  assert.equal(vps.code, 'datacenter');
  assert.equal(vps.subType, 'cloud_vps');

  const vpn = classifyIpType({
    ip: '45.142.26.2',
    asn: 'AS198093',
    ptr: null,
    orgText: 'Mullvad VPN',
    ipApi: { hosting: true },
  });
  assert.equal(vpn.code, 'datacenter');
  assert.equal(vpn.subType, 'vpn_hosting');

  const mob = classifyIpType({
    ip: '172.56.21.4',
    asn: 'AS21928',
    ptr: null,
    orgText: 'T-Mobile USA, Inc.',
    ipApi: { mobile: true, hosting: false },
    shodan: { ports: [] },
  });
  assert.equal(mob.code, 'mobile');
  assert.equal(mob.isMobile, true);
});

test('Self-reported residential IP operated by hosting / cloud / transit / non-broadband provider is classified by actual provider and flagged as residentialSpoofed', () => {
  // Case 1: Hosting/Cloud provider with spoofed residential PTR & ProxyCheck=Residential
  const fakeCloudRes = classifyIpType({
    ip: '198.51.100.45',
    asn: 'AS63949',
    ptr: 'home-dsl-45.example-broadband.net',
    orgText: 'Linode LLC',
    ipApi: { hosting: false, mobile: false },
    proxyCheck: { type: 'Residential' },
    peeringDb: { infoType: 'Content', name: 'Linode AS63949', found: true },
  });
  assert.equal(fakeCloudRes.code, 'datacenter');
  assert.equal(fakeCloudRes.isResidential, false);
  assert.equal(fakeCloudRes.residentialSpoofed, true);
  assert.notEqual(fakeCloudRes.ispStructure.code, 'dual_isp');

  // Case 2: B2B Transit / Wholesale NSP (Cogent AS174) with residential PTR & RDAP residential label
  const fakeTransitRes = classifyIpType({
    ip: '38.100.20.10',
    asn: 'AS174',
    ptr: 'broadband-38-100-20-10.isp-home.net',
    orgText: 'Cogent Communications',
    ipApi: { hosting: false, mobile: false },
    rdap: { netname: 'HOME-RESIDENTIAL-POOL', org: 'Cogent Communications' },
    peeringDb: { infoType: 'NSP', name: 'Cogent Communications, Inc.', found: true },
  });
  assert.equal(fakeTransitRes.code, 'transit');
  assert.equal(fakeTransitRes.isTransit, true);
  assert.equal(fakeTransitRes.isResidential, false);
  assert.equal(fakeTransitRes.residentialSpoofed, true);

  // Case 3: Non-broadband enterprise LLC self-reporting as residential via PTR
  const fakeEnterpriseRes = classifyIpType({
    ip: '203.0.113.55',
    asn: 'AS399999',
    ptr: 'home-fiber-55.apexcorp.com',
    orgText: 'Apex Solutions LLC',
    ipApi: { hosting: false, mobile: false },
    peeringDb: { infoType: 'Enterprise', name: 'Apex Solutions LLC', found: true },
  });
  assert.equal(fakeEnterpriseRes.code, 'business');
  assert.equal(fakeEnterpriseRes.isResidential, false);
  assert.equal(fakeEnterpriseRes.residentialSpoofed, true);

  // Case 4: Unlisted stealth hosting block caught via X4BNet Datacenter CIDR even when ipApi.hosting=false
  const stealthDc = classifyIpType({
    ip: '198.51.100.88',
    asn: 'AS399998',
    ptr: 'res-pool-88.unknownnet.io',
    orgText: 'Unknown Net Ltd',
    ipApi: { hosting: false, mobile: false },
    feedsRes: { x4bnetDc: { listed: true, cidr: '198.51.100.0/24' } },
  });
  assert.equal(stealthDc.code, 'datacenter');
  assert.equal(stealthDc.isDatacenter, true);
  assert.equal(stealthDc.residentialSpoofed, true);

  // Case 5: Real regional broadband ISP verified via PeeringDB Cable/DSL/ISP stays genuine residential
  const realRegionalIsp = classifyIpType({
    ip: '198.51.100.99',
    asn: 'AS399997',
    ptr: 'dyn-99.localfiber.net',
    orgText: 'LocalTown Communications',
    ipApi: { hosting: false, mobile: false },
    peeringDb: { infoType: 'Cable/DSL/ISP', name: 'LocalTown Fiber', found: true },
  });
  assert.equal(realRegionalIsp.code, 'residential');
  assert.equal(realRegionalIsp.isResidential, true);
  assert.equal(realRegionalIsp.residentialSpoofed, false);
  assert.equal(realRegionalIsp.ispStructure.code, 'dual_isp');
});

test('Unknown ASN classification via IPcat Named Datacenter and RIPEstat BGP Topology (fragmented_stub vs major_carrier)', () => {
  // Case 1: Completely unknown ASN unflagged by ipApi, caught via IPcat Named Datacenter + vendor extracted
  const ipcatHit = classifyIpType({
    ip: '198.51.100.150',
    asn: 'AS399911',
    ptr: 'home-150.stealthnet.example',
    orgText: 'StealthNet Services',
    ipApi: { hosting: false, mobile: false },
    feedsRes: { ipcatDc: { listed: true, vendor: 'M247 Europe', range: '198.51.100.0 - 198.51.100.255' } },
  });
  assert.equal(ipcatHit.code, 'datacenter');
  assert.equal(ipcatHit.isDatacenter, true);
  assert.equal(ipcatHit.vendor, 'M247 Europe');
  assert.equal(ipcatHit.residentialSpoofed, true);

  // Case 2: Unknown fragmented stub ASN buying transit from proxy-heavy upstream (AS9009 M247) -> leased_hosting + residentialSpoofed
  const fragmentedStub = classifyIpType({
    ip: '198.51.100.160',
    asn: 'AS399912',
    ptr: 'res-cable-160.fakeisp.example',
    orgText: 'Obscure Net Ltd',
    ipApi: { hosting: false, mobile: false },
    asnTopology: {
      asn: 'AS399912',
      v4PrefixCount: 10,
      v6PrefixCount: 0,
      v4TotalIps: 2560,
      slash24Count: 9,
      slash24Ratio: 90,
      leftNeighbours: 2,
      rightNeighbours: 0,
      upstreamAsns: ['AS9009', 'AS62240'],
      profile: 'fragmented_stub',
    },
  });
  assert.equal(fragmentedStub.code, 'datacenter');
  assert.equal(fragmentedStub.subType, 'leased_hosting');
  assert.equal(fragmentedStub.residentialSpoofed, true);

  // Case 3: Unknown genuine regional major carrier with 0 PeeringDB record verified via RIPEstat BGP Topology
  const unknownMajorCarrier = classifyIpType({
    ip: '198.51.100.170',
    asn: 'AS399913',
    ptr: 'dyn-170.regional-isp.example',
    orgText: 'Regional Telecom Group',
    ipApi: { hosting: false, mobile: false },
    asnTopology: {
      asn: 'AS399913',
      v4PrefixCount: 18,
      v6PrefixCount: 4,
      v4TotalIps: 262144,
      slash24Count: 2,
      slash24Ratio: 11,
      leftNeighbours: 4,
      rightNeighbours: 14,
      upstreamAsns: ['AS3356', 'AS1299'],
      profile: 'major_carrier',
    },
  });
  assert.equal(unknownMajorCarrier.code, 'residential');
  assert.equal(unknownMajorCarrier.isResidential, true);
  assert.equal(unknownMajorCarrier.residentialSpoofed, false);
});

test('Verified Official Crawlers (Googlebot, Bingbot, OpenAI GPTBot) are classified as crawler with 99% confidence, not generic datacenter', () => {
  const gbot = classifyIpType({
    ip: '66.249.66.1',
    asn: 'AS15169',
    ptr: 'crawl-66-249-66-1.googlebot.com',
    orgText: 'Google LLC',
    ipApi: { hosting: true },
    feedsRes: { verifiedCrawler: { listed: true, bot: 'Googlebot', cidr: '66.249.64.0/19' } },
  });
  assert.equal(gbot.code, 'crawler');
  assert.equal(gbot.isCrawler, true);
  assert.equal(gbot.isDatacenter, false);
  assert.equal(gbot.vendor, 'Googlebot');
  assert.equal(gbot.confidence, 99);
  assert.equal(gbot.ispStructure.code, 'verified_crawler');
});

test('Official CDN and Platform Whitelist feeds classify verified edges/platforms with 98% confidence', () => {
  const fastlyEdge = classifyIpType({
    ip: '151.101.1.69',
    asn: 'AS54113',
    orgText: 'Fastly',
    ipApi: { hosting: true },
    feedsRes: {
      officialWhitelistInfra: [{ id: 'fastly', name: 'Fastly Official CDN', category: 'cdn', cidr: '151.101.0.0/16' }],
    },
  });
  assert.equal(fastlyEdge.code, 'cdn');
  assert.equal(fastlyEdge.isCdn, true);
  assert.equal(fastlyEdge.isDatacenter, false);

  const tgNode = classifyIpType({
    ip: '149.154.167.50',
    asn: 'AS62041',
    orgText: 'Telegram Messenger Inc',
    ipApi: { hosting: true },
    feedsRes: {
      officialWhitelistInfra: [{ id: 'telegram', name: 'Telegram Official Datacenters', category: 'platform', cidr: '149.154.160.0/20' }],
    },
  });
  assert.equal(tgNode.code, 'platform');
  assert.equal(tgNode.isPlatform, true);
  assert.equal(tgNode.confidence, 98);
});

test('Official Cloud Region registries (GCP/OCI/DO) and Stripe/UptimeRobot whitelists classify accurately at 98% confidence', () => {
  const gcpHost = classifyIpType({
    ip: '34.35.130.5',
    asn: 'AS396982',
    orgText: 'Google Cloud',
    ipApi: { hosting: true },
    feedsRes: {
      officialCloud: { listed: true, provider: 'Google Cloud (GCP)', region: 'us-central1', cidr: '34.35.128.0/20' },
    },
  });
  assert.equal(gcpHost.code, 'datacenter');
  assert.equal(gcpHost.isDatacenter, true);
  assert.equal(gcpHost.vendor, 'Google Cloud (GCP)');
  assert.equal(gcpHost.cloudRegion, 'us-central1');
  assert.equal(gcpHost.confidence, 98);
  assert.match(gcpHost.usage, /us-central1/);

  // Stripe API hosted on AWS IP must be whitelisted as official platform (not AWS VPS)
  const stripeApi = classifyIpType({
    ip: '13.112.224.240',
    asn: 'AS16509',
    orgText: 'Amazon.com, Inc.',
    ipApi: { hosting: true },
    feedsRes: {
      officialWhitelistInfra: [{ id: 'stripeApi', name: 'Stripe Official API', category: 'platform', cidr: '13.112.224.240/32' }],
    },
  });
  assert.equal(stripeApi.code, 'platform');
  assert.equal(stripeApi.isPlatform, true);
  assert.equal(stripeApi.isDatacenter, false);
  assert.equal(stripeApi.vendor, 'Stripe Official API');
  assert.equal(stripeApi.confidence, 98);
});

test('Documentation / test-net and IANA special ranges are flagged as non-public, while globally reachable addresses stay public', () => {
  const specialIps = [
    '192.0.2.1',
    '198.51.100.1',
    '203.0.113.1',
    '192.88.99.1',
    '192.0.0.1',
    '198.18.0.1',
    '2001:db8::1',
    '3fff::1',
    '2001:10::1',
    '100::1',
    'febf::1',
    'fe80::1',
    '::1',
  ];
  for (const ip of specialIps) {
    assert.equal(checkSpecialIp(ip).special, true, `${ip} should be special`);
  }

  const publicIps = [
    '1.1.1.1',
    '8.8.8.8',
    '13.107.42.14',
    '192.0.0.9',
    '192.0.0.10',
    '2001:4860:4860::8888',
    '2606:4700:4700::1111',
    '2400:3200::1',
  ];
  for (const ip of publicIps) {
    assert.equal(checkSpecialIp(ip).special, false, `${ip} should stay public`);
  }
});
