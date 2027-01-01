import { useState } from 'react';
import { Play, AlertTriangle, ShieldCheck, Cpu } from 'lucide-react';
import { runBackendEmulate, runBackendEmulateHex } from '../engine/apiConfig';

const EDITABLE_REGS_64 = ['RDI', 'RSI', 'RDX', 'RCX', 'RAX', 'RBX', 'R8', 'R9'];
const EDITABLE_REGS_32 = ['EAX', 'EBX', 'ECX', 'EDX', 'ESI', 'EDI'];

export default function EmulatorPanel({
  disasm,
  sourceMode,
  lastFile,
  hexInput,
  arch,
  baseAddr,
  initialStartAddr,
  backendHealth,
}) {
  const effectiveArch = disasm?.arch || arch;
  const editableRegs = effectiveArch === 'x86-32' ? EDITABLE_REGS_32 : EDITABLE_REGS_64;
  const supported = effectiveArch === 'x86-64' || effectiveArch === 'x86-32';
  const emuOnline = Boolean(backendHealth?.engines?.sandbox?.active);

  const [regValues, setRegValues] = useState({});
  const [maxSteps, setMaxSteps] = useState(100);
  const [startAddr, setStartAddr] = useState(initialStartAddr || '');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleRun = async (e) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const cleanedRegs = {};
      for (const name of editableRegs) {
        if (regValues[name] !== undefined && String(regValues[name]).trim() !== '') {
          cleanedRegs[name] = String(regValues[name]).trim();
        }
      }

      let res;
      if (sourceMode === 'hex' && hexInput?.trim()) {
        res = await runBackendEmulateHex(hexInput, {
          arch: effectiveArch,
          baseAddr: disasm?.base_addr || baseAddr,
          startAddr: startAddr.trim() || null,
          maxSteps: Number(maxSteps),
          registers: cleanedRegs,
        });
      } else if (lastFile) {
        res = await runBackendEmulate(lastFile, {
          mode: disasm?.format === 'Raw' ? 'raw' : 'auto',
          arch: effectiveArch,
          baseAddr: disasm?.base_addr || baseAddr,
          startAddr: startAddr.trim() || null,
          maxSteps: Number(maxSteps),
          registers: cleanedRegs,
        });
      } else {
        throw new Error('No file or hex snippet available to emulate.');
      }
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Emulation failed.');
    } finally {
      setRunning(false);
    }
  };

  if (!supported) {
    return (
      <div className="empty-state">
        <div className="empty-icon"><Cpu size={20} /></div>
        <div className="empty-title">Emulation MVP supports x86-64 and x86-32</div>
        <div className="empty-desc">
          The current target architecture is <strong className="mono">{effectiveArch}</strong>. Disassembly and CFG work for ARM64; targeted Unicorn emulation currently supports x86-64 and x86-32.
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      <div className="notice notice-accent">
        <ShieldCheck size={18} className="notice-icon" />
        <div>
          <div className="notice-title">
            Isolated Virtual CPU (Unicorn {backendHealth?.engines?.sandbox?.unicorn_version || ''})
          </div>
          <div>
            Runs strictly inside isolated virtual RAM, read-only data sections (<span className="mono">.rodata/.rdata/.data</span>), and stack — zero OS syscalls, zero filesystem, zero network. Hard-capped at {maxSteps} instructions and 2s timeout.
          </div>
        </div>
      </div>

      {!emuOnline && (
        <div className="notice notice-amber">
          <AlertTriangle size={18} className="notice-icon" />
          <div>
            <div className="notice-title">Unicorn emulator engine offline</div>
            <div>Restart the FastAPI backend so the <span className="mono">/api/v1/emulate</span> engine reports active.</div>
          </div>
        </div>
      )}

      <form onSubmit={handleRun} className="surface-elevated" style={{ padding: '16px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <strong style={{ fontSize: 13.5 }}>Initial Registers (optional · decimal or 0x hex)</strong>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-muted)' }}>
              Start
              <input
                type="text"
                className="input-field mono"
                style={{ width: '118px', padding: '5px 8px', fontSize: 12 }}
                placeholder={disasm?.base_addr || 'entry'}
                value={startAddr}
                onChange={(e) => setStartAddr(e.target.value)}
              />
            </label>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-muted)' }}>
              Max Steps
              <select
                className="input-field mono"
                style={{ width: 'auto', padding: '5px 8px', fontSize: 12 }}
                value={maxSteps}
                onChange={(e) => setMaxSteps(Number(e.target.value))}
              >
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={250}>250</option>
                <option value={500}>500</option>
              </select>
            </label>
          </div>
        </div>

        <div className="emu-reg-inputs">
          {editableRegs.map((reg) => (
            <label key={reg} className="emu-reg-field">
              <span className="mono emu-reg-label">{reg}</span>
              <input
                type="text"
                className="input-field mono"
                style={{ padding: '6px 9px', fontSize: 12 }}
                placeholder="0x0"
                value={regValues[reg] || ''}
                onChange={(e) => setRegValues((prev) => ({ ...prev, [reg]: e.target.value }))}
              />
            </label>
          ))}
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Tip: Click any basic block in the <strong>Control-Flow Graph</strong> to jump its start address here automatically.
          </span>
          <button type="submit" id="emu-run-btn" className="btn btn-primary btn-sm" disabled={running}>
            <Play size={14} /> {running ? 'Emulating…' : 'Run Emulation'}
          </button>
        </div>
      </form>

      {error && (
        <div className="notice notice-danger" role="alert">
          <AlertTriangle size={18} className="notice-icon" />
          <div>{error}</div>
        </div>
      )}

      {result && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }} className="fade-in">
          <div className={`notice ${result.halted_cleanly ? 'notice-accent' : 'notice-amber'}`}>
            <Cpu size={18} className="notice-icon" />
            <div>
              <div className="notice-title">
                {result.stop_reason} · {result.steps_executed} step(s) executed
              </div>
              <div style={{ fontSize: 12.5 }}>
                Started at <span className="mono">{result.start_addr}</span> ({result.arch}, isolated virtual CPU)
                {result.mapped_data_sections?.length > 0 && (
                  <> · RO mapped: <span className="mono">{result.mapped_data_sections.join(', ')}</span></>
                )}
              </div>
            </div>
          </div>

          {/* Decoded CPU Flags */}
          {result.flags?.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <h2 style={{ fontSize: '15px' }}>CPU Flags (Before → After)</h2>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                {result.flags.map((fl) => (
                  <div
                    key={fl.name}
                    className={`emu-reg-card ${fl.changed ? 'changed' : ''}`}
                    style={{ minWidth: 112, padding: '8px 12px' }}
                    title={fl.desc}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <span className="mono" style={{ fontSize: 11, fontWeight: 700, color: fl.changed ? '#7cb0ff' : 'var(--text-muted)' }}>
                        {fl.name}
                      </span>
                      <span style={{ fontSize: 10, color: 'var(--text-muted)' }}>{fl.desc}</span>
                    </div>
                    <div className="mono" style={{ fontSize: 13.5, fontWeight: 700, marginTop: 3 }}>
                      {fl.after} {fl.changed ? <span style={{ fontSize: 10.5, color: 'var(--amber)' }}>(was {fl.before})</span> : null}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Register Diff */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <h2 style={{ fontSize: '15px' }}>CPU Registers (Before → After)</h2>
            <div className="emu-reg-grid">
              {result.registers.map((r) => (
                <div key={r.name} className={`emu-reg-card ${r.changed ? 'changed' : ''}`}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="mono" style={{ fontSize: 11, fontWeight: 700, color: r.changed ? '#7cb0ff' : 'var(--text-muted)' }}>
                      {r.name}
                    </span>
                    {r.changed && (
                      <span className="tag tag-amber" style={{ fontSize: 9.5, padding: '1px 5px' }}>CHANGED</span>
                    )}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: 'var(--text-primary)', marginTop: 4 }}>
                    {r.after}
                  </div>
                  <div className="mono" style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 2 }}>
                    dec {r.decimal}{r.changed ? ` · was ${r.before}` : ''}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Execution Trace */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <h2 style={{ fontSize: '15px' }}>Step-by-Step Execution Trace ({result.trace.length})</h2>
            <div className="disasm-listing" style={{ maxHeight: 340 }}>
              <div className="disasm-row disasm-header" style={{ gridTemplateColumns: '52px 104px 136px minmax(180px, 1fr) 160px' }}>
                <span>Step</span>
                <span>Address</span>
                <span>Bytes</span>
                <span>Instruction</span>
                <span>Notes</span>
              </div>
              {result.trace.map((t) => (
                <div
                  key={`${t.step}-${t.address}`}
                  className="disasm-row"
                  style={{
                    gridTemplateColumns: '52px 104px 136px minmax(180px, 1fr) 160px',
                    background: t.trapped ? 'rgba(240, 81, 42, 0.16)' : undefined,
                  }}
                >
                  <span className="mono" style={{ color: 'var(--text-muted)' }}>#{t.step}</span>
                  <span className="disasm-addr">{t.address}</span>
                  <span className="disasm-bytes">{t.bytes}</span>
                  <span className="disasm-code">
                    <span className="disasm-mnem">{t.mnemonic}</span>
                    {t.op_str && <span className="disasm-ops"> {t.op_str}</span>}
                    {t.trapped && (
                      <span className="tag tag-coral" style={{ marginLeft: 8, fontSize: 9.5, padding: '1px 6px' }}>
                        TRAPPED
                      </span>
                    )}
                  </span>
                  <span className="mono" style={{ fontSize: 11, color: '#8ea8d8' }}>
                    {t.comment ? `; ${t.comment}` : '—'}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Memory Read/Write Log */}
          {result.memory_log?.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <h2 style={{ fontSize: '15px' }}>Memory Access Log ({result.memory_log.length})</h2>
              <div className="surface-elevated table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Step</th>
                      <th>Op</th>
                      <th>Region</th>
                      <th>Address</th>
                      <th>Size</th>
                      <th>Value</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.memory_log.map((m, i) => (
                      <tr key={`${m.step}-${m.address}-${i}`}>
                        <td className="mono">#{m.step}</td>
                        <td>
                          <span className={`tag ${m.op === 'WRITE' ? 'tag-amber' : 'tag-info'}`} style={{ fontSize: 10, padding: '1px 6px' }}>
                            {m.op}
                          </span>
                        </td>
                        <td className="mono">{m.region}</td>
                        <td className="mono">{m.address}</td>
                        <td className="mono">{m.size} B</td>
                        <td className="mono">{m.value || '—'}</td>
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
  );
}
