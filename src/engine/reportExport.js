// Real report export helpers for JSON and plain-text summaries.

import { formatBytes } from './fileAnalyzer';

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function exportReportJSON(report) {
  const safeName = (report.file.name || 'sample').replace(/[^a-zA-Z0-9._-]/g, '_');
  const payload = {
    tool: 'OmniRE Frontend First-Pass Static Triage',
    generatedAt: new Date().toISOString(),
    backendVerdictStatus: report.backendStatus,
    note: 'Client-side static inspection only. No malware verdict has been generated because backend scanning engines are not yet connected.',
    file: report.file,
    format: report.format,
    hashes: report.hashes,
    entropy: {
      overall: report.entropy.overall,
      highEntropyBinCount: report.entropy.highEntropyBinCount,
      totalBins: report.entropy.bins.length,
    },
    observations: report.observations,
    headerInfo: report.headerInfo
      ? {
          kind: report.headerInfo.kind,
          fields: report.headerInfo.fields,
          sections: report.headerInfo.sections || undefined,
          totalPackets: report.headerInfo.totalPackets,
        }
      : null,
    stringStats: report.stringStats,
    sampleStrings: report.strings.slice(0, 250),
  };
  triggerDownload(`omnire_report_${safeName}.json`, JSON.stringify(payload, null, 2), 'application/json');
}

export function exportReportText(report) {
  const safeName = (report.file.name || 'sample').replace(/[^a-zA-Z0-9._-]/g, '_');
  const lines = [
    '================================================================',
    '  OmniRE — First-Pass Static File Triage Summary',
    '================================================================',
    `Analyzed At    : ${new Date(report.analyzedAt).toISOString()}`,
    `Verdict Status : Pending (Backend malware scanning engines not connected)`,
    '',
    '--- FILE METADATA ---',
    `Name           : ${report.file.name}`,
    `Size           : ${formatBytes(report.file.size)} (${report.file.size.toLocaleString()} bytes)`,
    `Detected Type  : ${report.format.label} (${report.format.category})`,
    `Signature      : ${report.format.magicHex || 'N/A'}`,
    `Browser MIME   : ${report.file.mime || 'Unspecified'}`,
    `Last Modified  : ${report.file.lastModified ? new Date(report.file.lastModified).toISOString() : 'Unknown'}`,
    '',
    '--- CRYPTOGRAPHIC HASHES ---',
    `SHA-256        : ${report.hashes.sha256}`,
    `SHA-1          : ${report.hashes.sha1}`,
    `CRC-32         : ${report.hashes.crc32}`,
    '',
    '--- ENTROPY PROFILE ---',
    `Overall Entropy: ${report.entropy.overall.toFixed(3)} / 8.000 bits/byte`,
    `High-Entropy   : ${report.entropy.highEntropyBinCount} of ${report.entropy.bins.length} regions (>= 7.0 bits/byte)`,
    '',
    '--- OBJECTIVE STATIC OBSERVATIONS ---',
    ...report.observations.map((o) => `[${o.level.toUpperCase()}] ${o.title} — ${o.detail}`),
    '',
  ];

  if (report.headerInfo) {
    lines.push(`--- PARSED ${report.headerInfo.kind} HEADER ---`);
    for (const f of report.headerInfo.fields) {
      lines.push(`${f.label.padEnd(22)}: ${f.value}`);
    }
    if (report.headerInfo.sections && report.headerInfo.sections.length > 0) {
      lines.push('');
      lines.push('Sections:');
      for (const s of report.headerInfo.sections) {
        const ent = s.entropy !== null ? s.entropy.toFixed(2) : '—';
        lines.push(`  ${s.name.padEnd(16)} ${s.virtualAddress.padEnd(18)} ${String(s.size).padStart(10)} B  ${s.flags.padEnd(4)}  H=${ent}`);
      }
    }
    lines.push('');
  }

  lines.push('--- STRING EXTRACTION SUMMARY ---');
  lines.push(`Total extracted : ${report.stringStats.total}${report.stringStats.capped ? ' (display capped)' : ''}`);
  lines.push(`URLs            : ${report.stringStats.urls}`);
  lines.push(`IPv4 candidates : ${report.stringStats.ips}`);
  lines.push(`File paths      : ${report.stringStats.paths}`);
  lines.push(`Notable tokens  : ${report.stringStats.keywords}`);
  lines.push('');
  lines.push('Note: This report reflects real client-side static inspection only.');
  lines.push('Full malware verdicts, YARA rules, and sandbox emulation require');
  lines.push('connecting the OmniRE backend analysis engines.');

  triggerDownload(`omnire_report_${safeName}.txt`, lines.join('\n'), 'text/plain;charset=utf-8');
}
