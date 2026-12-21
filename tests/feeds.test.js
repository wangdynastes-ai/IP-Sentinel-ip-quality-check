import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildBucketedCidrIndex,
  matchBucketedCidrIndex,
  parseIpcatCsv,
  matchIpcatIndex,
  parseC2IntelCsv,
  buildCloudRegionIndex,
  matchCloudRegionIndex,
  ipv6ToBigInt,
  buildLazyIpv6CidrIndex,
  matchLazyIpv6CidrIndex,
  binarySearchSortedIpv4Blob,
  binarySearchSortedIpv4CidrBlob,
} from '../server/services/feeds.js';

test('buildBucketedCidrIndex + matchBucketedCidrIndex matches /8, /16, /24, /32 CIDRs accurately and ignores comments', () => {
  const sample = [
    '# Comment header',
    '; Another comment',
    '45.62.100.0/24',
    '198.51.100.128/25 # inline comment',
    '203.0.113.77',
    '44.0.0.0/8',
    '10.0.0.0/8',
    '192.168.0.0/16',
    '172.16.0.0/12',
    '100.64.0.0/10',
  ].join('\n');

  const idxWithBogons = buildBucketedCidrIndex(sample, { ignoreBogons: false });
  assert.equal(idxWithBogons.count, 8);
  assert.deepEqual(matchBucketedCidrIndex('45.62.100.20', idxWithBogons), { cidr: '45.62.100.0/24' });
  assert.equal(matchBucketedCidrIndex('45.62.101.20', idxWithBogons), null);
  assert.deepEqual(matchBucketedCidrIndex('198.51.100.200', idxWithBogons), { cidr: '198.51.100.128/25' });
  assert.equal(matchBucketedCidrIndex('198.51.100.10', idxWithBogons), null);
  assert.deepEqual(matchBucketedCidrIndex('203.0.113.77', idxWithBogons), { cidr: '203.0.113.77/32' });
  assert.equal(matchBucketedCidrIndex('203.0.113.78', idxWithBogons), null);
  assert.deepEqual(matchBucketedCidrIndex('44.200.1.9', idxWithBogons), { cidr: '44.0.0.0/8' });
  assert.deepEqual(matchBucketedCidrIndex('10.1.2.3', idxWithBogons), { cidr: '10.0.0.0/8' });

  // With ignoreBogons=true (used for FireHOL L2), private/bogon ranges are stripped
  const idxNoBogons = buildBucketedCidrIndex(sample, { ignoreBogons: true });
  assert.equal(idxNoBogons.count, 4);
  assert.equal(matchBucketedCidrIndex('10.1.2.3', idxNoBogons), null);
  assert.equal(matchBucketedCidrIndex('192.168.1.1', idxNoBogons), null);
  assert.equal(matchBucketedCidrIndex('172.20.5.5', idxNoBogons), null);
  assert.equal(matchBucketedCidrIndex('100.64.1.1', idxNoBogons), null);
  assert.deepEqual(matchBucketedCidrIndex('45.62.100.20', idxNoBogons), { cidr: '45.62.100.0/24' });
});

test('parseIpcatCsv + matchIpcatIndex binary-searches named datacenter ranges including unsorted/nested entries', () => {
  const csv = [
    '# ipcat sample',
    '198.51.100.0,198.51.100.255,ExampleCloud VPS,https://example.com',
    '45.62.0.0,45.62.255.255,IT7 / BandwagonHost,https://it7.net',
    '45.62.100.0,45.62.100.255,IT7 Specific Node,https://it7.net',
    '159.65.0.0,159.65.255.255,DigitalOcean,https://digitalocean.com',
  ].join('\n');

  const idx = parseIpcatCsv(csv);
  assert.equal(idx.count, 4);

  const hit1 = matchIpcatIndex('159.65.10.20', idx);
  assert.equal(hit1.listed, true);
  assert.equal(hit1.vendor, 'DigitalOcean');
  assert.equal(hit1.range, '159.65.0.0 - 159.65.255.255');

  const hit2 = matchIpcatIndex('198.51.100.42', idx);
  assert.equal(hit2.listed, true);
  assert.equal(hit2.vendor, 'ExampleCloud VPS');

  // Inside wider parent range after a nested sub-range
  const hitParent = matchIpcatIndex('45.62.200.5', idx);
  assert.equal(hitParent.listed, true);
  assert.equal(hitParent.vendor, 'IT7 / BandwagonHost');

  // Outside all ranges
  assert.equal(matchIpcatIndex('73.15.22.10', idx), null);
  assert.equal(matchIpcatIndex('2001:4860:4860::8888', idx), null);
});

test('ipv6ToBigInt + buildLazyIpv6CidrIndex + matchLazyIpv6CidrIndex accurately matches IPv6 DROP/VPN/DC CIDRs', () => {
  assert.equal(ipv6ToBigInt('::1'), 1n);
  assert.equal(ipv6ToBigInt('2001:4860:4860::8888') > 0n, true);
  assert.equal(ipv6ToBigInt('not-an-ip'), null);

  const sampleV6 = [
    '; Spamhaus DROPv6 sample',
    '# comment',
    '2001:678:254::/48 ; SBL697648',
    '2a09:bac0::/29',
    '2606:4700::/32',
  ].join('\n');

  const idx = buildLazyIpv6CidrIndex(sampleV6);
  assert.equal(idx.count, 3);
  assert.equal(idx.rawBuckets, null); // Lazy: not parsed before first IPv6 query

  const hitDrop = matchLazyIpv6CidrIndex('2001:678:254:abcd::1', idx);
  assert.deepEqual(hitDrop, { cidr: '2001:678:254::/48', meta: 'SBL697648' });

  const hitWarp = matchLazyIpv6CidrIndex('2a09:bac5:1234::99', idx);
  assert.equal(hitWarp.cidr, '2a09:bac0::/29');

  assert.equal(matchLazyIpv6CidrIndex('2001:4860:4860::8888', idx), null);
  assert.equal(matchLazyIpv6CidrIndex('8.8.8.8', idx), null);
});

test('binarySearchSortedIpv4Blob locates first, middle, and last IPs in O(log N) and returns false on misses', () => {
  const sortedBlob = [
    '# AbuseIPDB 100% sample',
    '# Number of ips: 6',
    '1.0.164.165      # TH  AS23969   TOT',
    '1.1.220.166      # CN  AS4134    ChinaNet',
    '45.62.100.20     # US  AS25820   IT7',
    '101.100.176.199  # SG  AS56300   MyRepublic',
    '198.51.100.42    # US  AS64496   Test',
    '223.255.145.104  # HK  AS12345   Last',
  ].join('\n');

  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '1.0.164.165'), true);
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '45.62.100.20'), true);
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '101.100.176.199'), true);
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '223.255.145.104'), true);

  // Boundary misses
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '1.0.0.1'), false);
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '8.8.8.8'), false);
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '101.100.176.198'), false);
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '101.100.176.200'), false);
  assert.equal(binarySearchSortedIpv4Blob(sortedBlob, '223.255.255.254'), false);
});

test('binarySearchSortedIpv4CidrBlob matches sorted non-overlapping bare IPs and CIDRs in O(log N)', () => {
  const netset = [
    '# firehol_abusers_30d sample',
    '# Entries : 5',
    '1.0.210.182',
    '1.10.16.0/20',
    '45.62.100.0/24',
    '198.51.100.42',
    '223.255.145.0/24',
  ].join('\n');

  assert.deepEqual(binarySearchSortedIpv4CidrBlob(netset, '1.0.210.182'), { cidr: '1.0.210.182/32' });
  assert.deepEqual(binarySearchSortedIpv4CidrBlob(netset, '1.10.20.99'), { cidr: '1.10.16.0/20' });
  assert.deepEqual(binarySearchSortedIpv4CidrBlob(netset, '45.62.100.254'), { cidr: '45.62.100.0/24' });
  assert.deepEqual(binarySearchSortedIpv4CidrBlob(netset, '198.51.100.42'), { cidr: '198.51.100.42/32' });
  assert.deepEqual(binarySearchSortedIpv4CidrBlob(netset, '223.255.145.10'), { cidr: '223.255.145.0/24' });

  // Boundary misses
  assert.equal(binarySearchSortedIpv4CidrBlob(netset, '1.0.0.1'), null);
  assert.equal(binarySearchSortedIpv4CidrBlob(netset, '1.10.32.0'), null);
  assert.equal(binarySearchSortedIpv4CidrBlob(netset, '45.62.101.1'), null);
  assert.equal(binarySearchSortedIpv4CidrBlob(netset, '8.8.8.8'), null);
});

test('parseC2IntelCsv extracts active C2 IPs, IOC descriptions, and /24 neighbor buckets', () => {
  const csv = [
    '#ip,ioc',
    '1.117.74.144,Possible Cobaltstrike C2 IP',
    '198.51.100.22,Sliver C2 Server',
    'invalid-line',
  ].join('\n');
  const parsed = parseC2IntelCsv(csv);
  assert.equal(parsed.count, 2);
  assert.equal(parsed.byIp.get('1.117.74.144'), 'Possible Cobaltstrike C2 IP');
  assert.equal(parsed.byIp.get('198.51.100.22'), 'Sliver C2 Server');
  assert.equal(parsed.byPrefix24.get('198.51.100').length, 1);
});

test('buildCloudRegionIndex + matchCloudRegionIndex resolves longest-prefix IPv4 and lazy IPv6 cloud regions', () => {
  const idx = buildCloudRegionIndex(
    [
      { cidr: '34.35.0.0/16', region: 'europe-west1' },
      { cidr: '34.35.128.0/20', region: 'us-central1' },
      { cidr: '40.233.0.0/19', region: 'mx-monterrey-1' },
    ],
    [{ cidr: '2600:1900:4000::/44', region: 'us-east4' }]
  );
  assert.equal(idx.count, 4);
  assert.equal(idx.v6CompiledBuckets, null); // Lazy IPv6

  // Longest-prefix tie-break picks /20 over /16
  const hitSpecific = matchCloudRegionIndex('34.35.130.5', idx, 'Google Cloud (GCP)');
  assert.deepEqual(hitSpecific, {
    listed: true,
    provider: 'Google Cloud (GCP)',
    region: 'us-central1',
    cidr: '34.35.128.0/20',
  });

  const hitParent = matchCloudRegionIndex('34.35.10.5', idx, 'Google Cloud (GCP)');
  assert.equal(hitParent.region, 'europe-west1');

  const hitV6 = matchCloudRegionIndex('2600:1900:4000:abcd::1', idx, 'Google Cloud (GCP)');
  assert.deepEqual(hitV6, {
    listed: true,
    provider: 'Google Cloud (GCP)',
    region: 'us-east4',
    cidr: '2600:1900:4000::/44',
  });

  assert.equal(matchCloudRegionIndex('8.8.8.8', idx, 'Google Cloud (GCP)'), null);
});
