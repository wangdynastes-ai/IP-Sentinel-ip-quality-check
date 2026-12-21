import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildBucketedCidrIndex,
  matchBucketedCidrIndex,
  parseIpcatCsv,
  matchIpcatIndex,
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
