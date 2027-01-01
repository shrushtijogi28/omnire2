import { useState, useRef, useMemo, useEffect, useCallback } from 'react';
import {
  Cpu,
  UploadCloud,
  Search,
  AlertTriangle,
  GitBranch,
  Terminal,
  Play,
  ServerOff,
  Trash2,
} from 'lucide-react';
import { formatBytes, getCachedBytes } from '../engine/fileAnalyzer';
import { runBackendDisasm, runBackendDisasmHex } from '../engine/apiConfig';
import CfgGraph from './CfgGraph';
import EmulatorPanel from './EmulatorPanel';

export default function DisasmView({ report, backendHealth, autoDisasmNonce, onNavigate }) {
  const inputRef = useRef(null);
  const lastAutoNonceRef = useRef(0);
  const [dragging, setDragging] = useState(false);

  const [sourceMode, setSourceMode] = useState('file'); // 'file' | 'hex'
  const [lastFile, setLastFile] = useState(null);
  const [hexInput, setHexInput] = useState('');
  const [arch, setArch] = useState('x86-64');
  const [baseAddr, setBaseAddr] = useState('0x401000');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [disasm, setDisasm] = useState(null);

  const [activeTab, setActiveTab] = useState('disasm'); // 'disasm' | 'cfg' | 'emulate'
  const [query, setQuery] = useState('');
  const [selectedAddr, setSelectedAddr] = useState(null);
  const [selectedBlockId, setSelectedBlockId] = useState(null);
  const [emuStartAddr, setEmuStartAddr] = useState('');

  const backendOnline = Boolean(backendHealth?.engines?.disasm?.active);
  const cachedReportBytes = report ? getCachedBytes(report.id) : null;

  const filteredInsns = useMemo(() => {
    const list = disasm?.instructions || [];
    const q = query.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (ins) =>
        ins.address.toLowerCase().includes(q) ||
        ins.mnemonic.toLowerCase().includes(q) ||
        ins.op_str.toLowerCase().includes(q) ||
        (ins.symbol && ins.symbol.toLowerCase().includes(q)) ||
        (ins.comment && ins.comment.toLowerCase().includes(q))
    );
  }, [disasm, query]);

  const handleDisasmFile = useCallback(
    async (file, opts = {}) => {
      if (!file) return;
      setError('');
      setLoading(true);
      setLastFile(file);
      setSourceMode('file');
      setSelectedAddr(null);
      setSelectedBlockId(null);
      setEmuStartAddr('');
      try {
        const result = await runBackendDisasm(file, {
          arch,
          baseAddr,
          ...opts,
        });
        setDisasm(result);
        if (opts.switchToDisasm !== false) setActiveTab('disasm');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to disassemble file.');
      } finally {
        setLoading(false);
      }
    },
    [arch, baseAddr]
  );

  const handleDisasmLoadedReport = useCallback(async () => {
    if (!report || !cachedReportBytes) return;
    const blob = new Blob([cachedReportBytes], { type: 'application/octet-stream' });
    const file = new File([blob], report.file.name);
    await handleDisasmFile(file, { mode: 'auto' });
  }, [report, cachedReportBytes, handleDisasmFile]);

  // Seamless handoff: auto-disassemble when routed from File Scanner's "Analyze Code →" button
  useEffect(() => {
    if (
      autoDisasmNonce > 0 &&
      autoDisasmNonce !== lastAutoNonceRef.current &&
      report &&
      cachedReportBytes &&
      backendOnline
    ) {
      lastAutoNonceRef.current = autoDisasmNonce;
      handleDisasmLoadedReport();
    }
  }, [autoDisasmNonce, report, cachedReportBytes, backendOnline, handleDisasmLoadedReport]);

  const handleDisasmHex = async (e) => {
    e.preventDefault();
    if (!hexInput.trim()) {
      setError('Enter hexadecimal machine code bytes to disassemble.');
      return;
    }
    setError('');
    setLoading(true);
    setSelectedAddr(null);
    setSelectedBlockId(null);
    setEmuStartAddr('');
    try {
      const result = await runBackendDisasmHex(hexInput, { arch, baseAddr });
      setDisasm(result);
      setActiveTab('disasm');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to disassemble hex snippet.');
    } finally {
      setLoading(false);
    }
  };

  const handleJumpToSymbol = async (sym) => {
    if (!lastFile) return;
    await handleDisasmFile(lastFile, { mode: 'auto', startAddr: sym.address });
  };

  const handleSelectBlock = (block) => {
    setSelectedBlockId(block.id);
    setSelectedAddr(block.start_addr);
  };

  const handleOpenBlockInDisasm = (block) => {
    setSelectedAddr(block.start_addr);
    setActiveTab('disasm');
    setTimeout(() => {
      const el = document.getElementById(`insn-${block.start_addr}`);
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 60);
  };

  const handleEmulateFromBlock = (block) => {
    setEmuStartAddr(block.start_addr);
    setActiveTab('emulate');
  };

  const handleJumpToTarget = (addr) => {
    if (!addr) return;
    setSelectedAddr(addr);
    const el = document.getElementById(`insn-${addr}`);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  };

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="section-header-row">
        <div className="section-header">
          <div className="section-kicker">02 · Static &amp; Dynamic Analysis</div>
          <h1 className="section-title">Disassembly, CFG &amp; Emulation</h1>
          <p className="section-subtitle">
            Genuine offline x86-64/x86-32/ARM64 disassembly (<span className="mono">Capstone</span>) with symbol &amp; string resolution, accurate basic-block Control-Flow Graphs, and isolated virtual CPU emulation (<span className="mono">Unicorn</span>).
          </p>
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <span className={`tag ${backendOnline ? 'tag-emerald' : 'tag-amber'}`}>
            <span className={`status-dot ${backendOnline ? 'green' : 'amber'}`} />
            {backendOnline
              ? `Capstone ${backendHealth.engines.disasm.capstone_version}`
              : 'Disasm Offline'}
          </span>
          {backendHealth?.engines?.sandbox?.active && (
            <span className="tag tag-emerald">
              <span className="status-dot green" />
              Unicorn {backendHealth.engines.sandbox.unicorn_version}
            </span>
          )}
        </div>
      </div>

      {!backendOnline && (
        <div className="notice notice-amber">
          <ServerOff size={18} className="notice-icon" />
          <div>
            <div className="notice-title">Backend disassembler offline</div>
            <div>
              Start the FastAPI backend in <span className="mono">backend/</span> to run real Capstone disassembly, CFG generation, and Unicorn emulation.
            </div>
          </div>
        </div>
      )}

      {error && (
        <div className="notice notice-danger" role="alert">
          <AlertTriangle size={18} className="notice-icon" />
          <div>
            <div className="notice-title">Disassembly failed</div>
            <div>{error}</div>
          </div>
        </div>
      )}

      {/* Input Workspace */}
      <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
          <div className="pill-group">
            <button
              type="button"
              className={`filter-pill ${sourceMode === 'file' ? 'active' : ''}`}
              onClick={() => setSourceMode('file')}
            >
              Binary File (ELF / PE / Raw)
            </button>
            <button
              type="button"
              className={`filter-pill ${sourceMode === 'hex' ? 'active' : ''}`}
              onClick={() => setSourceMode('hex')}
            >
              Raw Hex Bytes
            </button>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-muted)' }}>
              Arch
              <select
                className="input-field mono"
                style={{ width: 'auto', padding: '5px 8px', fontSize: 12 }}
                value={arch}
                onChange={(e) => setArch(e.target.value)}
              >
                <option value="x86-64">x86-64</option>
                <option value="x86-32">x86-32</option>
                <option value="arm64">ARM64</option>
              </select>
            </label>

            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-muted)' }}>
              Base
              <input
                type="text"
                className="input-field mono"
                style={{ width: '108px', padding: '5px 8px', fontSize: 12 }}
                value={baseAddr}
                onChange={(e) => setBaseAddr(e.target.value)}
                aria-label="Base virtual address for raw disassembly"
              />
            </label>
          </div>
        </div>

        <input
          ref={inputRef}
          id="disasm-file-input"
          type="file"
          style={{ display: 'none' }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) handleDisasmFile(f);
            e.target.value = '';
          }}
        />

        {sourceMode === 'file' ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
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
                if (f) handleDisasmFile(f);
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
                {loading ? 'Disassembling binary…' : 'Drop an ELF, PE executable, or raw .bin file'}
              </div>
              <p className="dropzone-desc">
                Auto-detects entry point, executable code section (<span className="mono">.text</span>), data strings, and function symbols. Zero mock assembly.
              </p>
            </div>

            {report && (
              <div
                className="surface-elevated"
                style={{ padding: '12px 16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}
              >
                <div style={{ fontSize: 13 }}>
                  <span style={{ color: 'var(--text-muted)', marginRight: 8 }}>Loaded from File Scanner:</span>
                  <strong className="mono">{report.file.name}</strong>
                  <span style={{ color: 'var(--text-muted)', marginLeft: 8, fontSize: 12 }}>
                    ({report.format.label} · {formatBytes(report.file.size)})
                  </span>
                </div>

                {cachedReportBytes ? (
                  <button
                    type="button"
                    id="disasm-loaded-btn"
                    className="btn btn-primary btn-sm"
                    disabled={loading}
                    onClick={handleDisasmLoadedReport}
                  >
                    <Play size={13} /> Disassemble loaded file
                  </button>
                ) : (
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => onNavigate('scanner')}>
                    Re-upload in Scanner
                  </button>
                )}
              </div>
            )}
          </div>
        ) : (
          <form onSubmit={handleDisasmHex} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <textarea
              id="disasm-hex-textarea"
              className="input-field mono"
              rows={4}
              placeholder="Paste real machine code hex bytes here (spaces, newlines, and 0x prefixes allowed)…"
              value={hexInput}
              onChange={(e) => setHexInput(e.target.value)}
              style={{ resize: 'vertical', lineHeight: 1.5 }}
            />
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                Useful for learning x86-64/ARM64 assembly and testing small crackme snippets with zero binaries.
              </span>
              <button type="submit" id="disasm-hex-submit" className="btn btn-primary btn-sm" disabled={loading}>
                <Terminal size={14} /> {loading ? 'Disassembling…' : 'Disassemble & Build CFG'}
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Results Workspace */}
      {disasm ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }} className="fade-in">
          {/* Metrics */}
          <div className="stats-grid">
            <div className="stat-card">
              <span className="stat-label">Architecture</span>
              <span className="stat-value accent">{disasm.arch}</span>
              <span className="stat-note">{disasm.format} · {disasm.section_name}</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Entry / Base</span>
              <span className="stat-value mono" style={{ fontSize: '18px' }}>{disasm.base_addr}</span>
              <span className="stat-note">
                {disasm.entry_point ? `EP: ${disasm.entry_point}` : 'Raw snippet base'}
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Instructions</span>
              <span className="stat-value">{disasm.instruction_count}</span>
              <span className="stat-note">
                {disasm.annotated_count || 0} annotated · {disasm.symbols?.length || 0} symbol(s)
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Control-Flow Graph</span>
              <span className="stat-value">{disasm.cfg?.block_count || 0} blocks</span>
              <span className="stat-note">
                {disasm.cfg?.edge_count || 0} edges
                {disasm.cfg?.unreachable_count ? ` · ${disasm.cfg.unreachable_count} unreach` : ''}
              </span>
            </div>
          </div>

          {/* Functions / Symbols Quick-Jump Bar */}
          {disasm.symbols?.length > 0 && lastFile && (
            <div className="surface surface-padded" style={{ padding: '14px 18px', display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                <span className="mono" style={{ fontSize: 11, fontWeight: 600, letterSpacing: '0.08em', textTransform: 'uppercase', color: 'var(--text-muted)' }}>
                  Functions &amp; Entry Symbols ({disasm.symbols.length})
                </span>
                {disasm.data_sections?.length > 0 && (
                  <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                    Strings/data resolved from: <span style={{ color: '#7cb0ff' }}>{disasm.data_sections.join(', ')}</span>
                  </span>
                )}
              </div>
              <div className="pill-group" style={{ maxHeight: 88, overflowY: 'auto' }}>
                {disasm.symbols.slice(0, 40).map((sym) => (
                  <button
                    key={`${sym.name}-${sym.address}`}
                    type="button"
                    className={`filter-pill mono ${disasm.base_addr === sym.address ? 'active' : ''}`}
                    style={{ fontSize: 11, padding: '4px 10px' }}
                    onClick={() => handleJumpToSymbol(sym)}
                    title={`Disassemble starting at ${sym.address}`}
                  >
                    {sym.name} <span style={{ opacity: 0.65 }}>{sym.address}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="surface" style={{ overflow: 'hidden' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingRight: 12, borderBottom: '1px solid var(--border-subtle)', flexWrap: 'wrap' }}>
              <div className="tabs-bar" style={{ padding: '0 16px', borderBottom: 'none' }}>
                <button
                  type="button"
                  id="disasm-tab-listing"
                  className={`tab-btn ${activeTab === 'disasm' ? 'active' : ''}`}
                  onClick={() => setActiveTab('disasm')}
                >
                  <Terminal size={14} /> Disassembly
                  <span className="tab-count">{disasm.instruction_count}</span>
                </button>
                <button
                  type="button"
                  id="disasm-tab-cfg"
                  className={`tab-btn ${activeTab === 'cfg' ? 'active' : ''}`}
                  onClick={() => setActiveTab('cfg')}
                >
                  <GitBranch size={14} /> Control-Flow Graph
                  <span className="tab-count">{disasm.cfg?.block_count || 0}</span>
                </button>
                <button
                  type="button"
                  id="disasm-tab-emulate"
                  className={`tab-btn ${activeTab === 'emulate' ? 'active' : ''}`}
                  onClick={() => setActiveTab('emulate')}
                >
                  <Play size={14} /> Emulation
                </button>
              </div>

              <button
                type="button"
                className="btn btn-danger-ghost btn-sm"
                onClick={() => {
                  setDisasm(null);
                  setSelectedAddr(null);
                  setSelectedBlockId(null);
                  setEmuStartAddr('');
                }}
              >
                <Trash2 size={13} /> Clear
              </button>
            </div>

            <div className="surface-padded">
              {activeTab === 'disasm' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
                  <div style={{ display: 'flex', gap: '12px', alignItems: 'center', flexWrap: 'wrap' }}>
                    <div className="search-box">
                      <Search size={15} />
                      <input
                        type="text"
                        className="input-field"
                        placeholder="Filter by address, mnemonic, operand, symbol, or comment…"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                      />
                    </div>
                    <span className="tag">
                      {filteredInsns.length} of {disasm.instruction_count} shown
                    </span>
                  </div>

                  <div className="disasm-listing" role="region" aria-label="Disassembled instructions">
                    <div
                      className="disasm-row disasm-header"
                      style={{ gridTemplateColumns: '104px 150px minmax(190px, 1fr) 118px 180px' }}
                    >
                      <span>Address</span>
                      <span>Bytes</span>
                      <span>Instruction</span>
                      <span>Target</span>
                      <span>Annotation</span>
                    </div>
                    {filteredInsns.map((ins) => {
                      const isSelected = selectedAddr === ins.address;
                      return (
                        <div key={ins.address}>
                          {ins.symbol && (
                            <div className="disasm-symbol-bar">
                              <span>; ── {ins.symbol} ──</span>
                            </div>
                          )}
                          <div
                            id={`insn-${ins.address}`}
                            className={`disasm-row ${isSelected ? 'selected' : ''}`}
                            style={{ gridTemplateColumns: '104px 150px minmax(190px, 1fr) 118px 180px' }}
                            onClick={() => setSelectedAddr(ins.address)}
                          >
                            <span className="disasm-addr">{ins.address}</span>
                            <span className="disasm-bytes">{ins.bytes}</span>
                            <span className="disasm-code">
                              <span className={`disasm-mnem kind-${ins.kind}`}>{ins.mnemonic}</span>
                              {ins.op_str && <span className="disasm-ops"> {ins.op_str}</span>}
                            </span>
                            <span className="disasm-target">
                              {ins.target ? (
                                <button
                                  type="button"
                                  className="disasm-jump-link"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleJumpToTarget(ins.target);
                                  }}
                                >
                                  → {ins.target}
                                </button>
                              ) : ins.indirect ? (
                                <span className="tag tag-amber" style={{ fontSize: 9.5, padding: '1px 5px' }}>
                                  indirect
                                </span>
                              ) : (
                                '—'
                              )}
                            </span>
                            <span className="mono" style={{ fontSize: 11, color: '#8ea8d8', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={ins.comment || ''}>
                              {ins.comment ? `; ${ins.comment}` : ''}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {activeTab === 'cfg' && (
                <CfgGraph
                  cfg={disasm.cfg}
                  selectedBlockId={selectedBlockId}
                  onSelectBlock={handleSelectBlock}
                  onOpenBlockInDisasm={handleOpenBlockInDisasm}
                  onEmulateFromBlock={handleEmulateFromBlock}
                />
              )}

              {activeTab === 'emulate' && (
                <EmulatorPanel
                  key={emuStartAddr || disasm.base_addr}
                  disasm={disasm}
                  sourceMode={sourceMode}
                  lastFile={lastFile}
                  hexInput={hexInput}
                  arch={arch}
                  baseAddr={baseAddr}
                  initialStartAddr={emuStartAddr}
                  backendHealth={backendHealth}
                />
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="surface">
          <div className="empty-state">
            <div className="empty-icon">
              <Cpu size={20} />
            </div>
            <div className="empty-title">No disassembly generated yet</div>
            <div className="empty-desc">
              Upload an ELF or PE binary above, click <strong style={{ color: 'var(--text-primary)' }}>Analyze Code →</strong> from the File Scanner, or switch to <strong style={{ color: 'var(--text-primary)' }}>Raw Hex Bytes</strong> to inspect any machine-code snippet.
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
