import { useState, useRef } from 'react';
import {
  UploadCloud,
  FileCode2,
  Copy,
  Check,
  Download,
  FileText,
  RotateCcw,
  Trash2,
  AlertTriangle,
  Info,
  ShieldQuestion,
  ServerOff,
} from 'lucide-react';
import { formatBytes } from '../engine/fileAnalyzer';
import { BACKEND_ENGINES } from '../engine/apiConfig';
import { exportReportJSON, exportReportText } from '../engine/reportExport';
import EntropyChart from './EntropyChart';
import HexInspector from './HexInspector';
import StringsViewer from './StringsViewer';

const REPORT_TABS = [
  { id: 'overview', label: 'Summary & Engines' },
  { id: 'entropy', label: 'Entropy Profile' },
  { id: 'structure', label: 'Binary Structure' },
  { id: 'strings', label: 'Strings & Patterns' },
  { id: 'hex', label: 'Hex Inspector' },
];

export default function ScannerView({
  report,
  scanning,
  progress,
  error,
  onFileSelected,
  onClearReport,
  onNavigate,
}) {
  const [dragging, setDragging] = useState(false);
  const [activeTab, setActiveTab] = useState('overview');
  const [copiedKey, setCopiedKey] = useState(null);
  const inputRef = useRef(null);

  const handleDragOver = (e) => {
    e.preventDefault();
    if (!dragging) setDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      setActiveTab('overview');
      onFileSelected(file);
    }
  };

  const handleInputChange = (e) => {
    const file = e.target.files?.[0];
    if (file) {
      setActiveTab('overview');
      onFileSelected(file);
    }
    e.target.value = '';
  };

  const copyText = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // clipboard blocked — ignore gracefully
    }
  };

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="section-header-row">
        <div className="section-header">
          <div className="section-kicker">01 · Malware &amp; Security Triage</div>
          <h1 className="section-title">File &amp; Software Scanner</h1>
          <p className="section-subtitle">
            Upload any binary, executable, script, archive, firmware image, or capture. OmniRE runs an automated local first-pass inspection in your browser — hashing, magic bytes, binary headers, entropy distribution, and extracted strings — with zero files leaving your device until a backend engine is connected.
          </p>
        </div>
      </div>

      <input
        ref={inputRef}
        id="scanner-file-input"
        type="file"
        onChange={handleInputChange}
        style={{ display: 'none' }}
        aria-label="Upload file for scanning"
      />

      {error && (
        <div className="notice notice-danger" role="alert">
          <AlertTriangle size={18} className="notice-icon" />
          <div>
            <div className="notice-title">Could not analyze file</div>
            <div>{error}</div>
          </div>
        </div>
      )}

      {/* Upload Dropzone */}
      {!report && !scanning && (
        <>
          <div
            id="scanner-dropzone"
            className={`dropzone ${dragging ? 'dragging' : ''}`}
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            onClick={() => inputRef.current?.click()}
          >
            <div className="dropzone-icon">
              <UploadCloud size={24} strokeWidth={1.8} />
            </div>
            <div>
              <div className="dropzone-title">
                {dragging ? 'Release to inspect this file' : 'Drop any file or software package to scan'}
              </div>
              <p className="dropzone-desc" style={{ marginTop: 6 }}>
                Runs real client-side static triage immediately on upload. No sample files, mock threats, or pre-filled data are included.
              </p>
            </div>
            <button
              type="button"
              id="scanner-browse-btn"
              className="btn btn-primary"
              onClick={(e) => {
                e.stopPropagation();
                inputRef.current?.click();
              }}
            >
              Select file from device
            </button>
            <div className="dropzone-formats">
              {['PE / EXE / DLL', 'ELF', 'Mach-O', 'APK / JAR / ZIP', 'Scripts', 'PDF / Office', 'Firmware', 'PCAP / PCAPNG'].map((f) => (
                <span className="format-chip" key={f}>{f}</span>
              ))}
            </div>
          </div>

          <div className="notice notice-amber">
            <ShieldQuestion size={18} className="notice-icon" />
            <div>
              <div className="notice-title">Frontend phase: Client-side static pass active</div>
              <div>
                Your uploaded file is inspected locally in JavaScript using Web Crypto and byte parsing. Full malware verdicts (multi-engine AV signatures, YARA rules, dynamic sandbox emulation, and AI triage) will activate once the backend scanning API is connected.
              </div>
            </div>
          </div>
        </>
      )}

      {/* Active scanning progress */}
      {scanning && (
        <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
            <div>
              <div style={{ fontFamily: 'var(--font-display)', fontWeight: 600, fontSize: '16px' }}>
                Running first-pass static triage…
              </div>
              <div style={{ color: 'var(--text-secondary)', fontSize: '13px', marginTop: 2 }}>
                {progress.stage}
              </div>
            </div>
            <span className="mono" style={{ color: 'var(--accent)', fontSize: '13px', fontWeight: 600 }}>
              {progress.percent}%
            </span>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${progress.percent}%` }} />
          </div>
        </div>
      )}

      {/* Real Analysis Results */}
      {report && !scanning && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }} className="fade-in">
          {/* File Identity & Actions */}
          <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
            <div className="file-summary-head">
              <div className="file-identity">
                <div className="file-icon-box">
                  <FileCode2 size={22} strokeWidth={1.8} />
                </div>
                <div style={{ minWidth: 0 }}>
                  <div className="file-name">{report.file.name}</div>
                  <div className="file-meta-row">
                    <span className="tag tag-accent">{report.format.label}</span>
                    <span className="tag">{report.format.category}</span>
                    {report.format.executable && report.format.category !== 'Executable' && (
                      <span className="tag tag-amber">Executable</span>
                    )}
                    <span style={{ color: 'var(--text-muted)', fontSize: '12px', fontFamily: 'var(--font-mono)' }}>
                      {formatBytes(report.file.size)} · {new Date(report.analyzedAt).toLocaleString()}
                    </span>
                  </div>
                </div>
              </div>

              <div className="file-actions">
                <button
                  type="button"
                  id="scanner-rescan-btn"
                  className="btn btn-primary btn-sm"
                  onClick={() => inputRef.current?.click()}
                >
                  <RotateCcw size={14} /> Scan another file
                </button>
                <button
                  type="button"
                  id="scanner-export-json"
                  className="btn btn-secondary btn-sm"
                  onClick={() => exportReportJSON(report)}
                >
                  <Download size={14} /> JSON
                </button>
                <button
                  type="button"
                  id="scanner-export-txt"
                  className="btn btn-secondary btn-sm"
                  onClick={() => exportReportText(report)}
                >
                  <FileText size={14} /> Summary TXT
                </button>
                <button
                  type="button"
                  id="scanner-clear-btn"
                  className="btn btn-danger-ghost btn-sm"
                  onClick={onClearReport}
                  title="Clear current report from view"
                >
                  <Trash2 size={14} />
                </button>
              </div>
            </div>

            {/* Honest Verdict Separation Banner */}
            <div className="notice notice-amber">
              <ServerOff size={18} className="notice-icon" />
              <div>
                <div className="notice-title">
                  Malware verdict: Pending backend engine connection
                </div>
                <div>
                  Client-side static inspection completed on the real file bytes below. No clean/malicious verdict is displayed because signature scanners, YARA rules, and sandbox emulation are not yet connected to this frontend.
                </div>
              </div>
            </div>
          </div>

          {/* Real Computed Metrics */}
          <div className="stats-grid">
            <div className="stat-card">
              <span className="stat-label">File Size</span>
              <span className="stat-value">{formatBytes(report.file.size)}</span>
              <span className="stat-note mono">{report.file.size.toLocaleString()} bytes</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Shannon Entropy</span>
              <span className={`stat-value ${report.entropy.overall >= 7.0 ? 'amber' : 'accent'}`}>
                {report.entropy.overall.toFixed(3)}
              </span>
              <span className="stat-note">
                {report.entropy.overall >= 7.0
                  ? `${report.entropy.highEntropyBinCount} high-entropy bin(s) ≥ 7.0`
                  : 'Below 7.0 packed threshold'}
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Extracted Strings</span>
              <span className="stat-value">{report.stringStats.total.toLocaleString()}</span>
              <span className="stat-note">
                {report.stringStats.urls} URL · {report.stringStats.ips} IP · {report.stringStats.keywords} token
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Binary Header</span>
              <span className="stat-value">
                {report.headerInfo ? report.headerInfo.kind : 'Raw'}
              </span>
              <span className="stat-note">
                {report.headerInfo?.sections
                  ? `${report.headerInfo.totalSections} section(s) parsed`
                  : report.headerInfo?.totalPackets !== undefined
                    ? `${report.headerInfo.totalPackets} packet(s) parsed`
                    : report.format.detectionMethod}
              </span>
            </div>
          </div>

          {/* Cryptographic Hashes */}
          <div className="surface" style={{ overflow: 'hidden' }}>
            <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', letterSpacing: '0.08em', textTransform: 'uppercase', color: 'var(--text-muted)', fontWeight: 600 }}>
                Cryptographic Digests (computed locally via Web Crypto)
              </span>
              {report.format.magicHex && (
                <span className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                  Magic: <span style={{ color: 'var(--text-secondary)' }}>{report.format.magicHex.slice(0, 23)}</span>
                </span>
              )}
            </div>
            <div className="hash-list">
              {[
                { key: 'sha256', label: 'SHA-256', value: report.hashes.sha256 },
                { key: 'sha1', label: 'SHA-1', value: report.hashes.sha1 },
                { key: 'crc32', label: 'CRC-32', value: report.hashes.crc32 },
              ].map((h) => (
                <div className="hash-row" key={h.key}>
                  <span className="hash-algo">{h.label}</span>
                  <span className="hash-value" title={h.value}>{h.value}</span>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => copyText(h.key, h.value)}
                    aria-label={`Copy ${h.label} hash`}
                  >
                    {copiedKey === h.key ? <Check size={14} style={{ color: 'var(--accent)' }} /> : <Copy size={14} />}
                    {copiedKey === h.key ? 'Copied' : 'Copy'}
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Tabbed Detailed Summary */}
          <div className="surface" style={{ overflow: 'hidden' }}>
            <div className="tabs-bar" style={{ padding: '0 16px' }} role="tablist" aria-label="Scan report sections">
              {REPORT_TABS.map((tab) => {
                let count = null;
                if (tab.id === 'overview') count = report.observations.length;
                if (tab.id === 'strings') count = report.stringStats.total;
                if (tab.id === 'structure' && report.headerInfo?.sections) count = report.headerInfo.totalSections;
                if (tab.id === 'structure' && report.headerInfo?.totalPackets !== undefined) count = report.headerInfo.totalPackets;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    id={`report-tab-${tab.id}`}
                    role="tab"
                    aria-selected={activeTab === tab.id}
                    className={`tab-btn ${activeTab === tab.id ? 'active' : ''}`}
                    onClick={() => setActiveTab(tab.id)}
                  >
                    <span>{tab.label}</span>
                    {count !== null && <span className="tab-count">{count}</span>}
                  </button>
                );
              })}
            </div>

            <div
              className="surface-padded"
              role="tabpanel"
              aria-labelledby={`report-tab-${activeTab}`}
            >
              {activeTab === 'overview' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
                  <div className="split-grid">
                    {/* Objective Observations */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                      <h2 style={{ fontSize: '15px' }}>Objective Static Observations</h2>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                        {report.observations.map((obs, idx) => (
                          <div
                            key={idx}
                            className="surface-elevated"
                            style={{ padding: '12px 14px', display: 'flex', gap: '11px', alignItems: 'flex-start' }}
                          >
                            {obs.level === 'amber' ? (
                              <AlertTriangle size={16} style={{ color: 'var(--amber)', flexShrink: 0, marginTop: 2 }} />
                            ) : (
                              <Info size={16} style={{ color: obs.level === 'info' ? 'var(--info)' : 'var(--accent)', flexShrink: 0, marginTop: 2 }} />
                            )}
                            <div>
                              <div style={{ fontWeight: 500, fontSize: '13px', color: 'var(--text-primary)' }}>
                                {obs.title}
                              </div>
                              <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)', marginTop: 3 }}>
                                {obs.detail}
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* File Metadata */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                      <h2 style={{ fontSize: '15px' }}>File Properties</h2>
                      <div className="surface-elevated" style={{ padding: '6px 16px' }}>
                        <div className="kv-list">
                          <div className="kv-row">
                            <span className="kv-key">Filename</span>
                            <span className="kv-val">{report.file.name}</span>
                          </div>
                          <div className="kv-row">
                            <span className="kv-key">Extension</span>
                            <span className="kv-val">{report.file.extension ? `.${report.file.extension}` : 'None'}</span>
                          </div>
                          <div className="kv-row">
                            <span className="kv-key">Detected Format</span>
                            <span className="kv-val">{report.format.label}</span>
                          </div>
                          <div className="kv-row">
                            <span className="kv-key">Detection Basis</span>
                            <span className="kv-val">{report.format.detectionMethod}</span>
                          </div>
                          <div className="kv-row">
                            <span className="kv-key">Browser MIME Type</span>
                            <span className="kv-val">{report.file.mime || 'Not reported'}</span>
                          </div>
                          <div className="kv-row">
                            <span className="kv-key">Last Modified</span>
                            <span className="kv-val">
                              {report.file.lastModified ? new Date(report.file.lastModified).toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : 'Unknown'}
                            </span>
                          </div>
                        </div>
                      </div>

                      {report.format.category === 'Network Capture' && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          style={{ alignSelf: 'flex-start' }}
                          onClick={() => onNavigate('protocol')}
                        >
                          Open in Protocol Trace view
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Backend Engine Status Matrix */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                      <h2 style={{ fontSize: '15px' }}>Deep Scanning Engines</h2>
                      <span className="tag tag-amber">API Not Connected</span>
                    </div>
                    <div className="surface-elevated table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Engine</th>
                            <th>Layer</th>
                            <th>Planned Endpoint</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {BACKEND_ENGINES.map((engine) => (
                            <tr key={engine.id}>
                              <td>
                                <strong>{engine.name}</strong>
                                <div style={{ fontSize: '12px', color: 'var(--text-muted)', marginTop: 2 }}>
                                  {engine.description}
                                </div>
                              </td>
                              <td>{engine.category}</td>
                              <td className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
                                {engine.endpoint}
                              </td>
                              <td>
                                <span className="tag">Awaiting backend</span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}

              {activeTab === 'entropy' && <EntropyChart entropy={report.entropy} />}

              {activeTab === 'structure' && (
                <div>
                  {!report.headerInfo ? (
                    <div className="empty-state">
                      <div className="empty-title">No ELF, PE/COFF, or PCAP header detected</div>
                      <div className="empty-desc">
                        This client-side parser currently extracts structured headers for ELF binaries, Windows PE/MZ executables, and libpcap/PCAPNG captures. Detected format for this file is <strong style={{ color: 'var(--text-primary)' }}>{report.format.label}</strong>.
                      </div>
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                      <div>
                        <h2 style={{ fontSize: '15px', marginBottom: 10 }}>
                          Parsed {report.headerInfo.kind} Header Fields
                        </h2>
                        <div className="surface-elevated" style={{ padding: '4px 16px' }}>
                          <div className="kv-list">
                            {report.headerInfo.fields.map((f) => (
                              <div className="kv-row" key={f.label}>
                                <span className="kv-key">{f.label}</span>
                                <span className="kv-val">{f.value}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>

                      {report.headerInfo.sections && report.headerInfo.sections.length > 0 && (
                        <div>
                          <h2 style={{ fontSize: '15px', marginBottom: 10 }}>
                            Section Table ({report.headerInfo.sections.length}
                            {report.headerInfo.truncatedSections ? ` of ${report.headerInfo.totalSections}` : ''})
                          </h2>
                          <div className="surface-elevated table-wrap">
                            <table className="data-table">
                              <thead>
                                <tr>
                                  <th>Section</th>
                                  <th>Virtual Addr</th>
                                  <th>Raw Offset</th>
                                  <th>Size</th>
                                  <th>Flags</th>
                                  <th>Entropy</th>
                                </tr>
                              </thead>
                              <tbody>
                                {report.headerInfo.sections.map((sec, i) => (
                                  <tr key={`${sec.name}-${i}`}>
                                    <td className="mono" style={{ color: 'var(--text-primary)' }}>{sec.name}</td>
                                    <td className="mono">{sec.virtualAddress}</td>
                                    <td className="mono">{sec.rawOffset}</td>
                                    <td className="mono">{formatBytes(sec.size)}</td>
                                    <td>
                                      <span className={`tag ${sec.executable && sec.writable ? 'tag-amber' : sec.executable ? 'tag-accent' : ''}`}>
                                        {sec.flags}
                                      </span>
                                    </td>
                                    <td className="mono" style={{ color: sec.entropy !== null && sec.entropy >= 7.2 ? 'var(--amber)' : 'var(--text-secondary)' }}>
                                      {sec.entropy !== null ? sec.entropy.toFixed(3) : '—'}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'strings' && (
                <StringsViewer strings={report.strings} stats={report.stringStats} />
              )}

              {activeTab === 'hex' && <HexInspector report={report} />}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
