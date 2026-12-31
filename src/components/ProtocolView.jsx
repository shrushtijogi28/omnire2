import { useRef, useState } from 'react';
import { UploadCloud, Network, ServerOff } from 'lucide-react';
import { formatBytes } from '../engine/fileAnalyzer';

export default function ProtocolView({ report, scanning, onFileSelected }) {
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);

  const isCapture = report?.headerInfo?.kind === 'PCAP' || report?.headerInfo?.kind === 'PCAPNG';

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="section-header">
        <div className="section-kicker">03 · Protocol &amp; Format Reversing</div>
        <h1 className="section-title">Protocol Trace Inspector</h1>
        <p className="section-subtitle">
          Upload a real <span className="mono">.pcap</span> or <span className="mono">.pcapng</span> capture to parse header metadata and packet records directly in the browser. Automated message field inference activates once the backend protocol engine is connected.
        </p>
      </div>

      <input
        ref={inputRef}
        id="protocol-file-input"
        type="file"
        accept=".pcap,.pcapng,.cap,application/octet-stream"
        style={{ display: 'none' }}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) onFileSelected(f);
          e.target.value = '';
        }}
      />

      <div
        className={`dropzone dropzone-compact ${dragging ? 'dragging' : ''}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={(e) => {
          e.preventDefault();
          setDragging(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const f = e.dataTransfer?.files?.[0];
          if (f) onFileSelected(f);
        }}
        onClick={() => inputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
      >
        <div className="dropzone-icon" style={{ width: 44, height: 44 }}>
          <UploadCloud size={20} />
        </div>
        <div className="dropzone-title" style={{ fontSize: '16px' }}>
          {scanning ? 'Parsing capture file…' : 'Upload a PCAP or PCAPNG capture file'}
        </div>
        <p className="dropzone-desc">
          Parsed locally from the real binary records — zero dummy packets or simulated captures.
        </p>
      </div>

      <div className="notice notice-amber">
        <ServerOff size={18} className="notice-icon" />
        <div>
          <div className="notice-title">Automated field inference awaiting backend</div>
          <div>
            Client-side parsing reads global headers, packet counts, timestamps, and leading payload bytes. Protocol boundary and message field inference (<span className="mono">/api/v1/protocol/infer</span>) will connect in the backend phase.
          </div>
        </div>
      </div>

      {isCapture ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          <div className="surface surface-padded">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12, flexWrap: 'wrap', gap: 8 }}>
              <h2 style={{ fontSize: '16px' }}>{report.file.name}</h2>
              <span className="tag tag-accent">{report.headerInfo.kind} · {formatBytes(report.file.size)}</span>
            </div>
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

          {report.headerInfo.packets && report.headerInfo.packets.length > 0 && (
            <div className="surface" style={{ overflow: 'hidden' }}>
              <div style={{ padding: '14px 18px', borderBottom: '1px solid var(--border-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontWeight: 600, fontFamily: 'var(--font-display)', fontSize: '15px' }}>
                  Parsed Packet Records
                </span>
                <span className="mono" style={{ fontSize: '11.5px', color: 'var(--text-muted)' }}>
                  Showing {report.headerInfo.packets.length} of {report.headerInfo.totalPackets}
                </span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Timestamp (UTC)</th>
                      <th>Captured</th>
                      <th>Original</th>
                      <th>Offset</th>
                      <th>Leading Bytes (Hex)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.headerInfo.packets.map((pkt) => (
                      <tr key={pkt.index}>
                        <td className="mono">{pkt.index}</td>
                        <td className="mono" style={{ whiteSpace: 'nowrap' }}>{pkt.timestamp}</td>
                        <td className="mono">{pkt.inclLen} B</td>
                        <td className="mono">{pkt.origLen} B</td>
                        <td className="mono">{pkt.offset}</td>
                        <td className="mono" style={{ color: 'var(--text-primary)', whiteSpace: 'nowrap' }}>{pkt.headHex}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="surface">
          <div className="empty-state">
            <div className="empty-icon">
              <Network size={20} />
            </div>
            <div className="empty-title">No capture file loaded</div>
            <div className="empty-desc">
              {report
                ? `The currently loaded file (${report.file.name}) is ${report.format.label}, not a libpcap/PCAPNG capture. Upload a capture file above to inspect packets.`
                : 'Upload a .pcap or .pcapng file above to inspect its real header fields and packet frames.'}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
