import React, { useState } from 'react';
import { ArrowLeftRight, Download, History, Layers, Loader2, Play, Trash2 } from 'lucide-react';
import { useI18n } from '../i18n/index.jsx';
import { exportBatchAsCsv } from '../utils/export.js';

export default function BatchHistoryTab({
  history,
  currentIp,
  onClearHistory,
  onSelectTarget,
}) {
  const { lang, t, getPurityGrade, getIpTypeLabel, getIspStructLabel, getNativeLabel, getRpkiDetail } = useI18n();

  const [compareA, setCompareA] = useState(currentIp || '1.1.1.1');
  const [compareB, setCompareB] = useState(currentIp === '185.220.101.1' ? '1.1.1.1' : '185.220.101.1');
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState(null);
  const [compareResult, setCompareResult] = useState(null);

  const [inputText, setInputText] = useState('1.1.1.1\n8.8.8.8\n185.220.101.1\ngithub.com');
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState([]);
  const [error, setError] = useState(null);

  const runCompare = async () => {
    const a = compareA.trim();
    const b = compareB.trim();
    if (!a || !b) {
      setCompareError('Target A & B required');
      return;
    }
    setComparing(true);
    setCompareError(null);
    try {
      const [resA, resB] = await Promise.all([
        fetch(`/api/analyze?target=${encodeURIComponent(a)}&lang=${encodeURIComponent(lang)}`).then((r) => r.json()),
        fetch(`/api/analyze?target=${encodeURIComponent(b)}&lang=${encodeURIComponent(lang)}`).then((r) => r.json()),
      ]);
      if (!resA.ok) throw new Error(`A: ${resA.error}`);
      if (!resB.ok) throw new Error(`B: ${resB.error}`);
      setCompareResult({ a: resA.report, b: resB.report });
    } catch (err) {
      setCompareError(err.message);
    } finally {
      setComparing(false);
    }
  };

  const runBatch = async () => {
    const targets = inputText
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 20);
    if (targets.length === 0) return;

    setRunning(true);
    setError(null);
    setResults([]);
    try {
      const collected = [];
      const concurrency = 3;
      for (let i = 0; i < targets.length; i += concurrency) {
        const chunk = targets.slice(i, i + concurrency);
        const settled = await Promise.all(
          chunk.map(async (target) => {
            try {
              const res = await fetch(
                `/api/analyze?target=${encodeURIComponent(target)}&lang=${encodeURIComponent(lang)}`
              );
              const data = await res.json();
              if (!res.ok || !data.ok) {
                return { target, ok: false, error: data.error || `HTTP ${res.status}` };
              }
              return { target, ok: true, report: data.report };
            } catch (err) {
              return { target, ok: false, error: err.message };
            }
          })
        );
        collected.push(...settled);
        setResults([...collected]);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  };

  const compareRows = compareResult
    ? [
        {
          label: t('cmpRowPurity'),
          aVal: `${t('scoreUnit', { score: compareResult.a.purity.score })} (${getPurityGrade(compareResult.a.purity.level)})`,
          bVal: `${t('scoreUnit', { score: compareResult.b.purity.score })} (${getPurityGrade(compareResult.b.purity.level)})`,
          winner:
            compareResult.a.purity.score > compareResult.b.purity.score
              ? 'a'
              : compareResult.b.purity.score > compareResult.a.purity.score
                ? 'b'
                : null,
        },
        {
          label: t('cmpRowGeo'),
          aVal: `${compareResult.a.geo.flagEmoji} ${compareResult.a.geo.country} ${compareResult.a.geo.city} (${compareResult.a.geoConsensus?.agreementPct ?? 100}%)`,
          bVal: `${compareResult.b.geo.flagEmoji} ${compareResult.b.geo.country} ${compareResult.b.geo.city} (${compareResult.b.geoConsensus?.agreementPct ?? 100}%)`,
        },
        {
          label: t('cmpRowType'),
          aVal: `${getIpTypeLabel(compareResult.a.ipType)} · ${getIspStructLabel(compareResult.a.ipType.ispStructure)}`,
          bVal: `${getIpTypeLabel(compareResult.b.ipType)} · ${getIspStructLabel(compareResult.b.ipType.ispStructure)}`,
        },
        {
          label: t('cmpRowNative'),
          aVal: `${getNativeLabel(compareResult.a.nativeCheck)} (${compareResult.a.nativeCheck.regCountry || '-'}→${compareResult.a.nativeCheck.geoCountry || '-'})`,
          bVal: `${getNativeLabel(compareResult.b.nativeCheck)} (${compareResult.b.nativeCheck.regCountry || '-'}→${compareResult.b.nativeCheck.geoCountry || '-'})`,
          winner:
            compareResult.a.nativeCheck.isNative && !compareResult.b.nativeCheck.isNative
              ? 'a'
              : compareResult.b.nativeCheck.isNative && !compareResult.a.nativeCheck.isNative
                ? 'b'
                : null,
        },
        {
          label: t('cmpRowAnon'),
          aVal: compareResult.a.anonymity.isAnonymous ? compareResult.a.anonymity.proxyType : t('clean'),
          bVal: compareResult.b.anonymity.isAnonymous ? compareResult.b.anonymity.proxyType : t('clean'),
          winner:
            !compareResult.a.anonymity.isAnonymous && compareResult.b.anonymity.isAnonymous
              ? 'a'
              : !compareResult.b.anonymity.isAnonymous && compareResult.a.anonymity.isAnonymous
                ? 'b'
                : null,
        },
        {
          label: t('cmpRowSubnet'),
          aVal: `${t('cSegmentPolluted', { count: compareResult.a.subnetContamination?.pollutedNeighbors ?? 0 })} (${compareResult.a.subnetContamination?.cidr24 || '-'})`,
          bVal: `${t('cSegmentPolluted', { count: compareResult.b.subnetContamination?.pollutedNeighbors ?? 0 })} (${compareResult.b.subnetContamination?.cidr24 || '-'})`,
          winner:
            (compareResult.a.subnetContamination?.pollutedNeighbors ?? 0) < (compareResult.b.subnetContamination?.pollutedNeighbors ?? 0)
              ? 'a'
              : (compareResult.b.subnetContamination?.pollutedNeighbors ?? 0) < (compareResult.a.subnetContamination?.pollutedNeighbors ?? 0)
                ? 'b'
                : null,
        },
        {
          label: t('cmpRowThreat'),
          aVal: `DNSBL ${compareResult.a.dnsbl.listedCount}/${compareResult.a.dnsbl.totalChecked} · ${compareResult.a.abuse.isAttackSource ? t('vAttackYes') : t('vAttackClean')}`,
          bVal: `DNSBL ${compareResult.b.dnsbl.listedCount}/${compareResult.b.dnsbl.totalChecked} · ${compareResult.b.abuse.isAttackSource ? t('vAttackYes') : t('vAttackClean')}`,
          winner:
            compareResult.a.dnsbl.listedCount < compareResult.b.dnsbl.listedCount
              ? 'a'
              : compareResult.b.dnsbl.listedCount < compareResult.a.dnsbl.listedCount
                ? 'b'
                : null,
        },
        {
          label: t('cmpRowRpki'),
          aVal: getRpkiDetail(compareResult.a.bgpSecurity),
          bVal: getRpkiDetail(compareResult.b.bgpSecurity),
        },
        {
          label: t('cmpRowScenarios'),
          aVal: `OpenAI ${compareResult.a.scenarios?.find((s) => s.id === 'openai')?.score ?? '-'}% · TikTok ${compareResult.a.scenarios?.find((s) => s.id === 'tiktok')?.score ?? '-'}%`,
          bVal: `OpenAI ${compareResult.b.scenarios?.find((s) => s.id === 'openai')?.score ?? '-'}% · TikTok ${compareResult.b.scenarios?.find((s) => s.id === 'tiktok')?.score ?? '-'}%`,
        },
      ]
    : [];

  return (
    <div className="content-stack">
      {/* Side-by-Side Comparison */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <ArrowLeftRight size={17} color="var(--accent)" />
              {t('cmpTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 2 }}>{t('cmpSub')}</div>
          </div>
          {currentIp && (
            <button type="button" className="btn btn-sm" onClick={() => setCompareA(currentIp)}>
              {t('cmpFillCurrent')}
            </button>
          )}
        </div>

        <div className="search-row">
          <input
            type="text"
            className="form-input"
            style={{ flex: 1, minWidth: 180 }}
            placeholder={t('cmpPlaceholderA')}
            value={compareA}
            onChange={(e) => setCompareA(e.target.value)}
          />
          <input
            type="text"
            className="form-input"
            style={{ flex: 1, minWidth: 180 }}
            placeholder={t('cmpPlaceholderB')}
            value={compareB}
            onChange={(e) => setCompareB(e.target.value)}
          />
          <button type="button" className="btn btn-primary" onClick={runCompare} disabled={comparing}>
            {comparing ? <Loader2 size={15} className="spinner" /> : <ArrowLeftRight size={15} />}
            {comparing ? t('cmpRunning') : t('cmpBtn')}
          </button>
        </div>

        {compareError && (
          <div className="alert-box alert-danger" style={{ marginTop: 12 }}>
            {compareError}
          </div>
        )}

        {compareResult && (
          <div className="data-table-wrap" style={{ marginTop: 14 }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t('cmpColDim')}</th>
                  <th style={{ cursor: 'pointer', color: 'var(--accent)' }} onClick={() => onSelectTarget(compareResult.a.ip)}>
                    A · <span className="mono">{compareResult.a.ip}</span>
                  </th>
                  <th style={{ cursor: 'pointer', color: 'var(--accent)' }} onClick={() => onSelectTarget(compareResult.b.ip)}>
                    B · <span className="mono">{compareResult.b.ip}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {compareRows.map((row) => (
                  <tr key={row.label}>
                    <td style={{ fontWeight: 600, color: 'var(--text-secondary)' }}>{row.label}</td>
                    <td style={row.winner === 'a' ? { color: 'var(--emerald)', fontWeight: 600 } : undefined}>
                      {row.aVal}
                    </td>
                    <td style={row.winner === 'b' ? { color: 'var(--emerald)', fontWeight: 600 } : undefined}>
                      {row.bVal}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Batch Scanner */}
      <div className="panel">
        <div className="panel-header">
          <div>
            <h3 className="panel-title">
              <Layers size={17} color="var(--accent)" />
              {t('batchTitle')}
            </h3>
            <div className="panel-subtitle" style={{ marginTop: 2 }}>{t('batchSub')}</div>
          </div>
          {results.length > 0 && (
            <button type="button" className="btn btn-sm" onClick={() => exportBatchAsCsv(results)}>
              <Download size={14} /> {t('batchExportCsv')}
            </button>
          )}
        </div>

        <textarea
          className="form-textarea"
          rows={4}
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          placeholder={t('batchPlaceholder')}
        />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12, flexWrap: 'wrap', gap: 10 }}>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>{t('batchHint')}</span>
          <button type="button" className="btn btn-primary" onClick={runBatch} disabled={running}>
            {running ? <Loader2 size={15} className="spinner" /> : <Play size={15} />}
            {running ? t('batchRunning') : t('batchBtn')}
          </button>
        </div>

        {error && (
          <div className="alert-box alert-danger" style={{ marginTop: 12 }}>
            {error}
          </div>
        )}

        {results.length > 0 && (
          <div className="data-table-wrap" style={{ marginTop: 14 }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t('histColIp')}</th>
                  <th>{t('histColGeo')}</th>
                  <th>{t('histColType')}</th>
                  <th>{t('histColPurity')}</th>
                  <th>{t('cmpRowAnon')}</th>
                  <th>{t('cmpRowThreat')}</th>
                </tr>
              </thead>
              <tbody>
                {results.map((item, idx) => {
                  if (!item.ok) {
                    return (
                      <tr key={idx}>
                        <td className="mono">{item.target}</td>
                        <td colSpan={5} style={{ color: 'var(--crimson)' }}>{item.error}</td>
                      </tr>
                    );
                  }
                  const r = item.report;
                  const scoreBadge = r.purity.score >= 85 ? 'badge-ok' : r.purity.score >= 55 ? 'badge-warn' : 'badge-danger';
                  const anonLabels = [r.anonymity.isTor && 'Tor', r.anonymity.isVpn && 'VPN', r.anonymity.isProxy && 'Proxy'].filter(Boolean);

                  return (
                    <tr key={idx} style={{ cursor: 'pointer' }} onClick={() => onSelectTarget(r.ip)}>
                      <td>
                        <div className="mono" style={{ fontWeight: 600, color: 'var(--accent)' }}>{r.ip}</div>
                        {r.resolvedFrom && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{r.resolvedFrom}</div>}
                      </td>
                      <td>
                        <div>{r.geo.flagEmoji} {r.geo.country} {r.geo.city}</div>
                        <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{r.network.asn} · {r.network.isp}</div>
                      </td>
                      <td>
                        <div>{getIpTypeLabel(r.ipType)}</div>
                        <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{getNativeLabel(r.nativeCheck)}</div>
                      </td>
                      <td>
                        <span className={`tab-badge ${scoreBadge}`}>{t('scoreUnit', { score: r.purity.score })}</span>
                      </td>
                      <td>
                        {anonLabels.length > 0 ? (
                          <span className="tab-badge badge-danger">{anonLabels.join(' + ')}</span>
                        ) : (
                          <span className="tab-badge badge-ok">{t('clean')}</span>
                        )}
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          <span className={`tab-badge ${r.dnsbl.listedCount > 0 ? 'badge-danger' : 'badge-ok'}`}>
                            DNSBL {r.dnsbl.listedCount}
                          </span>
                          {(r.subnetContamination?.pollutedNeighbors || 0) > 0 && (
                            <span className="tab-badge badge-warn">/24: {r.subnetContamination.pollutedNeighbors}</span>
                          )}
                          {r.abuse.isAttackSource && <span className="tab-badge badge-danger">{t('vAttackYes')}</span>}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Local History */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">
            <History size={17} color="var(--accent)" />
            {t('histTitle', { count: history.length })}
          </h3>
          <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{t('histEphemeral')}</span>
          {history.length > 0 && (
            <button type="button" className="btn btn-sm" onClick={onClearHistory}>
              <Trash2 size={13} /> {t('histClear')}
            </button>
          )}
        </div>

        {history.length > 0 ? (
          <div className="data-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>{t('histColIp')}</th>
                  <th>{t('histColGeo')}</th>
                  <th>{t('histColType')}</th>
                  <th>{t('histColPurity')}</th>
                  <th>{t('histColTime')}</th>
                </tr>
              </thead>
              <tbody>
                {history.map((h) => (
                  <tr key={`${h.ip}-${h.ts}`} style={{ cursor: 'pointer' }} onClick={() => onSelectTarget(h.ip)}>
                    <td className="mono" style={{ fontWeight: 600, color: 'var(--accent)' }}>{h.ip}</td>
                    <td>{h.flag} {h.location}</td>
                    <td>{h.typeLabel}</td>
                    <td>
                      <span className={`tab-badge ${h.score >= 85 ? 'badge-ok' : h.score >= 55 ? 'badge-warn' : 'badge-danger'}`}>
                        {t('scoreUnit', { score: h.score })}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                      {new Date(h.ts).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>{t('histEmpty')}</div>
        )}
      </div>
    </div>
  );
}
