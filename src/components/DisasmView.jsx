import { Cpu, ServerOff, ArrowRight } from 'lucide-react';
import { formatBytes } from '../engine/fileAnalyzer';

export default function DisasmView({ report, onNavigate }) {
  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="section-header">
        <div className="section-kicker">02 · Static &amp; Dynamic Analysis</div>
        <h1 className="section-title">Disassembly, CFG &amp; Emulation</h1>
        <p className="section-subtitle">
          Unified workspace for x86-64 MVP instruction disassembly, control-flow graph mapping, and targeted emulation. Results populate from the backend engine without manual tool switching.
        </p>
      </div>

      <div className="notice notice-amber">
        <ServerOff size={18} className="notice-icon" />
        <div>
          <div className="notice-title">Backend disassembler &amp; emulator not connected</div>
          <div>
            No synthetic assembly or mock control-flow graph is shown here. Once the backend analysis API (<span className="mono">/api/v1/disasm</span> &amp; <span className="mono">/api/v1/emulate</span>) is connected, uploaded binaries will disassemble directly into this workspace.
          </div>
        </div>
      </div>

      <div className="split-grid">
        <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <h2 style={{ fontSize: '16px' }}>Target Binary</h2>
          {report ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div className="surface-elevated" style={{ padding: '6px 16px' }}>
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">Loaded File</span>
                    <span className="kv-val">{report.file.name}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Format</span>
                    <span className="kv-val">{report.format.label}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Size</span>
                    <span className="kv-val">{formatBytes(report.file.size)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">SHA-256 (prefix)</span>
                    <span className="kv-val">{report.hashes.sha256.slice(0, 20)}…</span>
                  </div>
                </div>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                style={{ alignSelf: 'flex-start' }}
                onClick={() => onNavigate('scanner')}
              >
                Inspect client-side triage <ArrowRight size={14} />
              </button>
            </div>
          ) : (
            <div className="empty-state" style={{ padding: '24px 12px' }}>
              <div className="empty-icon">
                <Cpu size={20} />
              </div>
              <div className="empty-title">No binary loaded</div>
              <div className="empty-desc">
                Upload an executable or crackme sample in the File Scanner first so it is queued for backend disassembly.
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => onNavigate('scanner')}
              >
                Go to File Scanner
              </button>
            </div>
          )}
        </div>

        <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <h2 style={{ fontSize: '16px' }}>Planned MVP Pipeline</h2>
          <div className="surface-elevated" style={{ padding: '6px 16px' }}>
            <div className="kv-list">
              <div className="kv-row">
                <span className="kv-key">MVP Architecture</span>
                <span className="kv-val">x86-64 (scope locked)</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Disassembler</span>
                <span className="kv-val">Awaiting backend</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Control-Flow Graph</span>
                <span className="kv-val">Awaiting backend</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Targeted Emulation</span>
                <span className="kv-val">Awaiting backend</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Out of MVP Scope</span>
                <span className="kv-val">Symbolic exec &amp; deep IR lifting</span>
              </div>
            </div>
          </div>
          <p style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
            Scope decisions match the OmniRE pitch deck (Risks &amp; Mitigations): start with one architecture (x86-64) and safe, controlled samples before expanding.
          </p>
        </div>
      </div>
    </div>
  );
}
