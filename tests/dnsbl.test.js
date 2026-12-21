import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DNSBL_ZONES,
  checkDnsbls,
  checkDnswl,
  dohQueryDetailed,
  interpretDnsblCodes,
  interpretDnsblResponse,
  interpretDnswlResponse,
  interpretMailspikeWlResponse,
} from '../server/services/doh.js';

const spfblZone = DNSBL_ZONES.find((z) => z.zone === 'dnsbl.spfbl.net');
const mailspikeZone = DNSBL_ZONES.find((z) => z.zone === 'bl.mailspike.net');
const droneblZone = DNSBL_ZONES.find((z) => z.zone === 'dnsbl.dronebl.org');
const torDanZone = DNSBL_ZONES.find((z) => z.zone === 'tor.dan.me.uk');
const spamcopZone = DNSBL_ZONES.find((z) => z.zone === 'bl.spamcop.net');

test('SPFBL 127.0.0.2 is classified as confirmed malicious spam reputation hit and preserves raw code', () => {
  const res = interpretDnsblResponse(spfblZone, {
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.2' }] },
  });
  assert.equal(res.status, 'listed');
  assert.equal(res.classification, 'malicious');
  assert.equal(res.listed, true);
  assert.equal(res.isSuspicious, false);
  assert.equal(res.isAttribute, false);
  assert.equal(res.isUnknownCode, false);
  assert.deepEqual(res.rawCodes, ['127.0.0.2']);
  assert.deepEqual(res.codes, ['127.0.0.2']);
  assert.equal(res.codeDetails[0].codeKey, 'spfbl_2');
  assert.equal(res.dnsStatus, 'NOERROR');
  assert.equal(res.dnsRcode, 0);
});

test('SPFBL 127.0.0.3 is classified as suspicious / mail server config warning (not confirmed blacklist)', () => {
  const res = interpretDnsblResponse(spfblZone, {
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.3' }] },
  });
  assert.equal(res.status, 'suspicious');
  assert.equal(res.classification, 'suspicious');
  assert.equal(res.listed, false);
  assert.equal(res.isSuspicious, true);
  assert.equal(res.isAttribute, false);
  assert.deepEqual(res.rawCodes, ['127.0.0.3']);
  assert.equal(res.codeDetails[0].codeKey, 'spfbl_3');
});

test('SPFBL 127.0.0.4 is classified as non-malicious network attribute marker (residential / dynamic / NAT / no mail server)', () => {
  const res = interpretDnsblResponse(spfblZone, {
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.4' }] },
  });
  assert.equal(res.status, 'attribute');
  assert.equal(res.classification, 'network_attribute');
  assert.equal(res.listed, false);
  assert.equal(res.isSuspicious, false);
  assert.equal(res.isAttribute, true);
  assert.equal(res.isUnknownCode, false);
  assert.deepEqual(res.rawCodes, ['127.0.0.4']);
  assert.equal(res.codeDetails[0].codeKey, 'spfbl_4');
});

test('SPFBL unrecognized 127.0.0.x codes return unknown_code without inferring blacklist hit', () => {
  for (const code of ['127.0.0.1', '127.0.0.5', '127.0.0.99', '127.1.2.3']) {
    const res = interpretDnsblResponse(spfblZone, {
      dohData: { Status: 0, Answer: [{ type: 1, data: code }] },
    });
    assert.equal(res.status, 'unknown_code', `code ${code} must be unknown_code`);
    assert.equal(res.classification, 'unknown');
    assert.equal(res.listed, false);
    assert.equal(res.isUnknownCode, true);
    assert.deepEqual(res.rawCodes, [code]);
    assert.equal(res.codeDetails[0].codeKey, 'unknown_code');
  }
});

test('Multi-code SPFBL responses preserve all raw codes and prioritize accurately', () => {
  const maliciousAndAttr = interpretDnsblCodes(spfblZone, ['127.0.0.4', '127.0.0.2']);
  assert.equal(maliciousAndAttr.status, 'listed');
  assert.equal(maliciousAndAttr.listed, true);
  assert.deepEqual(maliciousAndAttr.rawCodes, ['127.0.0.4', '127.0.0.2']);
  assert.equal(maliciousAndAttr.codeDetails.length, 2);

  const attrAndUnknown = interpretDnsblCodes(spfblZone, ['127.0.0.4', '127.0.0.99']);
  assert.equal(attrAndUnknown.status, 'unknown_code');
  assert.equal(attrAndUnknown.listed, false);
  assert.deepEqual(attrAndUnknown.rawCodes, ['127.0.0.4', '127.0.0.99']);
});

test('DNSBL query-blocked 127.255.255.x codes are treated as query_error and preserve raw code', () => {
  const res = interpretDnsblResponse(spfblZone, {
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.255.255.254' }] },
  });
  assert.equal(res.status, 'query_error');
  assert.equal(res.dnsStatus, 'QUERY_BLOCKED');
  assert.equal(res.listed, false);
  assert.deepEqual(res.rawCodes, ['127.255.255.254']);
});

test('NXDOMAIN, NODATA, DNS query failures (SERVFAIL/REFUSED), and Timeout are handled distinctly', () => {
  const nxdomain = interpretDnsblResponse(spfblZone, { dohData: { Status: 3 } });
  assert.equal(nxdomain.status, 'clean');
  assert.equal(nxdomain.dnsStatus, 'NXDOMAIN');
  assert.equal(nxdomain.dnsRcode, 3);
  assert.equal(nxdomain.listed, false);

  const nodata = interpretDnsblResponse(spfblZone, { dohData: { Status: 0, Answer: [] } });
  assert.equal(nodata.status, 'clean');
  assert.equal(nodata.dnsStatus, 'NODATA');
  assert.equal(nodata.dnsRcode, 0);
  assert.equal(nodata.listed, false);

  const servfail = interpretDnsblResponse(spfblZone, { dohData: { Status: 2 } });
  assert.equal(servfail.status, 'query_error');
  assert.equal(servfail.dnsStatus, 'SERVFAIL');
  assert.equal(servfail.dnsRcode, 2);
  assert.equal(servfail.listed, false);

  const refused = interpretDnsblResponse(spfblZone, { dohData: { Status: 5 } });
  assert.equal(refused.status, 'query_error');
  assert.equal(refused.dnsStatus, 'REFUSED');
  assert.equal(refused.dnsRcode, 5);

  const timeoutErr = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  const timedOut = interpretDnsblResponse(spfblZone, { error: timeoutErr });
  assert.equal(timedOut.status, 'timeout');
  assert.equal(timedOut.dnsStatus, 'TIMEOUT');
  assert.equal(timedOut.listed, false);

  const netErr = new Error('connect ECONNREFUSED');
  const queryErr = interpretDnsblResponse(spfblZone, { error: netErr });
  assert.equal(queryErr.status, 'query_error');
  assert.equal(queryErr.dnsStatus, 'QUERY_ERROR');
  assert.equal(queryErr.listed, false);
});

test('Other DNSBL zones do not blanket-mark all 127.0.0.x codes as malicious blacklists', () => {
  // Mailspike neutral/good reputation codes 127.0.0.15-20 must NOT be blacklisted
  const msGood = interpretDnsblCodes(mailspikeZone, ['127.0.0.18']);
  assert.equal(msGood.status, 'attribute');
  assert.equal(msGood.listed, false);
  assert.deepEqual(msGood.rawCodes, ['127.0.0.18']);

  // Mailspike L2 suspicious
  const msSusp = interpretDnsblCodes(mailspikeZone, ['127.0.0.13']);
  assert.equal(msSusp.status, 'suspicious');
  assert.equal(msSusp.listed, false);

  // Mailspike L5 / Z malicious
  const msBad = interpretDnsblCodes(mailspikeZone, ['127.0.0.2']);
  assert.equal(msBad.status, 'listed');
  assert.equal(msBad.listed, true);

  // Dan.me.uk Tor uses 127.0.0.100; 127.0.0.2 is unknown
  assert.equal(interpretDnsblCodes(torDanZone, ['127.0.0.100']).status, 'listed');
  assert.equal(interpretDnsblCodes(torDanZone, ['127.0.0.2']).status, 'unknown_code');

  // DroneBL 127.0.0.8 = SOCKS proxy (malicious + proxyHint), 127.0.0.2 = sample (attribute), 127.0.0.99 = unknown
  const dbSocks = interpretDnsblCodes(droneblZone, ['127.0.0.8']);
  assert.equal(dbSocks.status, 'listed');
  assert.equal(dbSocks.codeDetails[0].proxyHint, true);
  assert.equal(interpretDnsblCodes(droneblZone, ['127.0.0.2']).status, 'attribute');
  assert.equal(interpretDnsblCodes(droneblZone, ['127.0.0.99']).status, 'unknown_code');
});

test('checkDnsbls aggregates listed, suspicious, attribute, unknown, query_error, timeout, and clean separately', async () => {
  const testZones = [spfblZone, mailspikeZone, droneblZone, torDanZone, spamcopZone];
  const mockQuery = async (qName) => {
    if (qName.endsWith('.dnsbl.spfbl.net')) {
      return { ok: true, data: { Status: 0, Answer: [{ type: 1, data: '127.0.0.4' }] } };
    }
    if (qName.endsWith('.bl.mailspike.net')) {
      return { ok: true, data: { Status: 0, Answer: [{ type: 1, data: '127.0.0.13' }] } };
    }
    if (qName.endsWith('.dnsbl.dronebl.org')) {
      return { ok: true, data: { Status: 0, Answer: [{ type: 1, data: '127.0.0.99' }] } };
    }
    if (qName.endsWith('.tor.dan.me.uk')) {
      return { ok: true, data: { Status: 2 } }; // SERVFAIL
    }
    if (qName.endsWith('.bl.spamcop.net')) {
      return {
        ok: false,
        errorType: 'timeout',
        dnsStatus: 'TIMEOUT',
        error: new DOMException('Timed out', 'TimeoutError'),
      };
    }
    return { ok: true, data: { Status: 3 } };
  };

  const report = await checkDnsbls('9.9.9.9', { skipTxt: true, queryFn: mockQuery, zones: testZones });
  assert.equal(report.supported, true);
  assert.equal(report.listedCount, 0);
  assert.equal(report.attributeCount, 1);
  assert.equal(report.suspiciousCount, 1);
  assert.equal(report.unknownCount, 1);
  assert.equal(report.errorCount, 1);
  assert.equal(report.timeoutCount, 1);
  assert.equal(report.totalChecked, 3); // attribute + suspicious + unknown succeeded; SERVFAIL & timeout excluded

  const byZone = Object.fromEntries(report.results.map((r) => [r.zone, r]));
  assert.equal(byZone['dnsbl.spfbl.net'].status, 'attribute');
  assert.deepEqual(byZone['dnsbl.spfbl.net'].rawCodes, ['127.0.0.4']);
  assert.equal(byZone['bl.mailspike.net'].status, 'suspicious');
  assert.equal(byZone['dnsbl.dronebl.org'].status, 'unknown_code');
  assert.equal(byZone['tor.dan.me.uk'].status, 'query_error');
  assert.equal(byZone['tor.dan.me.uk'].dnsStatus, 'SERVFAIL');
  assert.equal(byZone['bl.spamcop.net'].status, 'timeout');
  assert.equal(byZone['bl.spamcop.net'].dnsStatus, 'TIMEOUT');
});

test('dohQueryDetailed separates HTTP query failure from AbortError timeout', async () => {
  const httpFail = await dohQueryDetailed('test.dnsbl.spfbl.net', 'A', 1000, {
    fetchFn: async () => ({ ok: false, status: 502 }),
  });
  assert.equal(httpFail.ok, false);
  assert.equal(httpFail.errorType, 'query_error');
  assert.equal(httpFail.dnsStatus, 'HTTP_502');

  const timeoutFail = await dohQueryDetailed('test.dnsbl.spfbl.net', 'A', 1000, {
    fetchFn: async () => {
      throw new DOMException('Aborted', 'TimeoutError');
    },
  });
  assert.equal(timeoutFail.ok, false);
  assert.equal(timeoutFail.errorType, 'timeout');
  assert.equal(timeoutFail.dnsStatus, 'TIMEOUT');
});

test('interpretDnswlResponse parses DNSWL.org categories/trust levels and rejects 127.0.0.255 rate-limit codes', () => {
  const googleMail = interpretDnswlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.5.0' }] },
  });
  assert.equal(googleMail.listed, true);
  assert.equal(googleMail.status, 'whitelisted');
  assert.equal(googleMail.categoryCode, 5);
  assert.equal(googleMail.trustLevel, 0);
  assert.match(googleMail.categoryLabel, /ISP/);

  const highTrustBank = interpretDnswlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.2.3' }] },
  });
  assert.equal(highTrustBank.listed, true);
  assert.equal(highTrustBank.trustLevel, 3);
  assert.equal(highTrustBank.trustLabel, 'High Trust');

  const blocked = interpretDnswlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.255' }] },
  });
  assert.equal(blocked.listed, false);
  assert.equal(blocked.status, 'query_error');

  const notListed = interpretDnswlResponse({ dohData: { Status: 3 } });
  assert.equal(notListed.listed, false);
  assert.equal(notListed.status, 'not_listed');
});

test('interpretMailspikeWlResponse parses H2–H5 whitelist codes, rejects H0/H1/rate-limit/unknown codes', () => {
  const h3 = interpretMailspikeWlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.18' }] },
  });
  assert.equal(h3.listed, true);
  assert.equal(h3.status, 'whitelisted');
  assert.equal(h3.grade, 'H3');
  assert.equal(h3.trust, 'high');
  assert.equal(h3.rawCode, '127.0.0.18');

  const h2 = interpretMailspikeWlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.17' }] },
  });
  assert.equal(h2.listed, true);
  assert.equal(h2.grade, 'H2');
  assert.equal(h2.trust, 'medium');

  const neutralH1 = interpretMailspikeWlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.16' }] },
  });
  assert.equal(neutralH1.listed, false);
  assert.equal(neutralH1.status, 'not_listed');

  const blocked = interpretMailspikeWlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.255.255.254' }] },
  });
  assert.equal(blocked.listed, false);
  assert.equal(blocked.status, 'query_error');

  const unknown = interpretMailspikeWlResponse({
    dohData: { Status: 0, Answer: [{ type: 1, data: '127.0.0.99' }] },
  });
  assert.equal(unknown.listed, false);
  assert.equal(unknown.status, 'unknown_code');

  const nx = interpretMailspikeWlResponse({ dohData: { Status: 3 } });
  assert.equal(nx.listed, false);
  assert.equal(nx.status, 'not_listed');
});
