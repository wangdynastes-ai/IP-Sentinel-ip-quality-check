export function downloadTextFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/**
 * Reduce the client-side leak diagnostics to pass/warn/leak verdicts only.
 * Raw addresses (WebRTC candidates, LAN IPs, IPv6, DNS resolvers) are deliberately NOT exported,
 * so a shared report can never reveal the reader's real network details.
 */
export function summarizeLeaks(leakState) {
  if (!leakState?.completedAt) return null;
  const headerStatus =
    leakState.headers?.anonymityLevel === 'transparent'
      ? 'leak'
      : leakState.headers?.anonymityLevel === 'anonymous'
        ? 'warn'
        : 'safe';
  return {
    completedAt: leakState.completedAt,
    webrtc: leakState.webrtc?.status || null,
    dns: leakState.dns?.status || null,
    dualStack: leakState.dualStack?.status || null,
    timezone: leakState.timezone?.status || null,
    httpHeaders: headerStatus,
    fingerprint: leakState.fingerprint?.status || null,
  };
}

function safeName(ip) {
  return String(ip).replace(/[^a-zA-Z0-9.-]/g, '_');
}

export function exportReportAsJson(report, leakState) {
  const payload = {
    generatedBy: 'IP Sentinel',
    exportedAt: new Date().toISOString(),
    report,
    clientLeakSummary: summarizeLeaks(leakState),
  };
  downloadTextFile(`ip-sentinel-${safeName(report.ip)}.json`, JSON.stringify(payload, null, 2), 'application/json;charset=utf-8');
}

export function exportReportAsMarkdown(report, leakState) {
  const lines = [
    `# IP Sentinel Report — ${report.ip}`,
    ``,
    `- Generated: ${new Date(report.analyzedAt).toLocaleString()}`,
    `- Purity score: **${report.purity.score} / 100** (risk ${report.purity.riskScore})`,
    `- IP type: ${report.ipType.label} (${report.ipType.usage})`,
    `- ISP structure: ${report.ipType.ispStructure?.label || '-'}`,
    `- Native / Broadcast: ${report.nativeCheck.label} — ${report.nativeCheck.detail}`,
    `- GeoIP consensus: ${report.geoConsensus?.summary || '-'}`,
    `- BGP RPKI: ${report.bgpSecurity?.label || '-'}`,
    `- /24 neighbours: ${report.subnetContamination?.label || '-'}`,
    `- Location: ${report.geo.country} ${report.geo.region} ${report.geo.city} (${report.geo.countryCode || '-'})`,
    `- Network: ${report.network.asn || '-'} · ${report.network.isp} · ${report.network.org}`,
    `- BGP prefix: ${report.network.prefix || '-'}`,
    `- PTR: ${report.network.ptr || '-'} (FCrDNS: ${report.network.fcrdnsVerified ? 'yes' : 'no'})`,
    ``,
    `## Verdict`,
    `- Proxy: ${report.anonymity.isProxy ? 'detected' : 'no'}`,
    `- VPN: ${report.anonymity.isVpn ? `detected (${report.anonymity.vpnProvider || 'VPN'})` : 'no'}`,
    `- Tor exit: ${report.anonymity.isTor ? 'detected' : 'no'}`,
    `- Abuse: ${report.abuse.isAbuser ? 'listed' : 'clean'}`,
    `- Attack source: ${report.abuse.isAttackSource ? 'detected' : 'clean'}`,
    `- DNSBL hits: ${report.dnsbl.listedCount} / ${report.dnsbl.totalChecked}`,
    ``,
    `## Score breakdown`,
    ...report.purity.factors.map((f) => `- **${f.label}** (${f.impact === 0 ? '±0' : f.impact}): ${f.detail}`),
  ];

  if (report.scenarios?.length) {
    lines.push(``, `## Scenario compatibility`);
    lines.push(...report.scenarios.map((s) => `- **${s.name}**: ${s.score}% — ${s.reasons.join('; ')}`));
  }

  const leaks = summarizeLeaks(leakState);
  if (leaks) {
    lines.push(
      ``,
      `## Browser leak check (verdicts only)`,
      `- WebRTC: ${leaks.webrtc}`,
      `- DNS: ${leaks.dns}`,
      `- IPv4/IPv6: ${leaks.dualStack}`,
      `- Timezone: ${leaks.timezone}`,
      `- HTTP headers: ${leaks.httpHeaders}`,
      `- Fingerprint: ${leaks.fingerprint}`
    );
  }

  downloadTextFile(`ip-sentinel-${safeName(report.ip)}.md`, lines.join('\n'), 'text/markdown;charset=utf-8');
}

export function exportBatchAsCsv(results) {
  const clean = (value) => {
    // Neutralise spreadsheet formula injection
    const s = String(value ?? '');
    return /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  };
  const header = ['Target', 'IP', 'Country', 'ISP', 'Type', 'NativeStatus', 'PurityScore', 'RiskScore', 'Proxy/VPN/Tor', 'DNSBL_Hits', 'AttackSource'];
  const rows = results.map((item) => {
    if (!item.ok) {
      return [item.target, '', '', '', 'ERROR', '', '', '', '', '', item.error];
    }
    const r = item.report;
    const anon =
      [r.anonymity.isTor && 'Tor', r.anonymity.isVpn && 'VPN', r.anonymity.isProxy && 'Proxy'].filter(Boolean).join('+') ||
      'Clean';
    return [
      item.target,
      r.ip,
      `${r.geo.country} ${r.geo.city}`.trim(),
      r.network.isp,
      r.ipType.label,
      r.nativeCheck.label,
      r.purity.score,
      r.purity.riskScore,
      anon,
      `${r.dnsbl.listedCount}/${r.dnsbl.totalChecked}`,
      r.abuse.isAttackSource ? 'YES' : 'NO',
    ];
  });
  const csv = [header, ...rows]
    .map((row) => row.map((cell) => `"${clean(cell).replace(/"/g, '""')}"`).join(','))
    .join('\n');
  downloadTextFile(`ip-sentinel-batch-${Date.now()}.csv`, `\uFEFF${csv}`, 'text/csv;charset=utf-8');
}
