import { useState, useMemo } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { getCachedBytes, formatOffset } from '../engine/fileAnalyzer';

const PAGE_BYTES = 256; // 16 rows x 16 bytes
const ROW_BYTES = 16;

export default function HexInspector({ report }) {
  const [pageOffset, setPageOffset] = useState(0);
  const [jumpInput, setJumpInput] = useState('');

  const bytes = useMemo(() => {
    const cached = getCachedBytes(report.id);
    if (cached) return cached;
    if (report.headPreview && report.headPreview.length > 0) {
      return new Uint8Array(report.headPreview);
    }
    return new Uint8Array(0);
  }, [report.id, report.headPreview]);

  const isPartial = !getCachedBytes(report.id) && report.file.size > bytes.length;
  const maxOffset = Math.max(0, Math.floor((Math.max(bytes.length, 1) - 1) / PAGE_BYTES) * PAGE_BYTES);

  const rows = useMemo(() => {
    const list = [];
    const end = Math.min(bytes.length, pageOffset + PAGE_BYTES);
    for (let off = pageOffset; off < end; off += ROW_BYTES) {
      const slice = bytes.subarray(off, Math.min(end, off + ROW_BYTES));
      const hexParts = [];
      let ascii = '';
      for (let i = 0; i < ROW_BYTES; i++) {
        if (i < slice.length) {
          const b = slice[i];
          hexParts.push({ val: b.toString(16).toUpperCase().padStart(2, '0'), isNull: b === 0 });
          ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
        } else {
          hexParts.push({ val: '  ', isNull: true });
          ascii += ' ';
        }
      }
      list.push({ offset: off, hexParts, ascii });
    }
    return list;
  }, [bytes, pageOffset]);

  const handleJump = (e) => {
    e.preventDefault();
    const trimmed = jumpInput.trim();
    if (!trimmed) return;
    const parsed = trimmed.toLowerCase().startsWith('0x')
      ? parseInt(trimmed, 16)
      : parseInt(trimmed, 10);
    if (!Number.isFinite(parsed) || parsed < 0) return;
    const clamped = Math.min(parsed, Math.max(0, bytes.length - 1));
    setPageOffset(Math.floor(clamped / PAGE_BYTES) * PAGE_BYTES);
  };

  if (bytes.length === 0) {
    return (
      <div className="empty-state">
        <div className="empty-title">No raw bytes available</div>
        <div className="empty-desc">
          The uploaded file is 0 bytes long. Re-upload a non-empty file to inspect its hex layout.
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      {isPartial && (
        <div className="notice notice-amber">
          <div style={{ fontSize: '12.5px' }}>
            Showing the saved first {bytes.length} bytes from session history. Re-upload the original file to page through all {report.file.size.toLocaleString()} bytes.
          </div>
        </div>
      )}

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={pageOffset === 0}
            onClick={() => setPageOffset(Math.max(0, pageOffset - PAGE_BYTES))}
          >
            <ChevronLeft size={14} /> Prev
          </button>
          <span className="mono" style={{ fontSize: '12px', color: 'var(--text-secondary)', padding: '0 6px' }}>
            {formatOffset(pageOffset, 8)} – {formatOffset(Math.min(bytes.length, pageOffset + PAGE_BYTES) - 1, 8)}
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={pageOffset >= maxOffset}
            onClick={() => setPageOffset(Math.min(maxOffset, pageOffset + PAGE_BYTES))}
          >
            Next <ChevronRight size={14} />
          </button>
        </div>

        <form onSubmit={handleJump} style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <input
            type="text"
            className="input-field mono"
            style={{ width: '165px', padding: '6px 10px', fontSize: '12px' }}
            placeholder="Offset (e.g. 0x100)"
            value={jumpInput}
            onChange={(e) => setJumpInput(e.target.value)}
            aria-label="Jump to byte offset"
          />
          <button type="submit" className="btn btn-secondary btn-sm">
            Jump
          </button>
        </form>
      </div>

      <div className="hex-viewer" role="region" aria-label="Hexadecimal byte dump">
        <div className="hex-row" style={{ color: 'var(--text-muted)', borderBottom: '1px solid var(--border-subtle)', paddingBottom: 6, marginBottom: 6 }}>
          <span>OFFSET</span>
          <span>00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</span>
          <span className="hex-ascii" style={{ color: 'var(--text-muted)' }}>ASCII</span>
        </div>
        {rows.map((row) => (
          <div className="hex-row" key={row.offset}>
            <span className="hex-offset">{row.offset.toString(16).toUpperCase().padStart(8, '0')}</span>
            <span className="hex-bytes">
              {row.hexParts.slice(0, 8).map((b, i) => (
                <span key={i} className={b.isNull ? 'null-byte' : ''}>
                  {b.val}{i < 7 ? ' ' : ''}
                </span>
              ))}
              {'  '}
              {row.hexParts.slice(8, 16).map((b, i) => (
                <span key={i + 8} className={b.isNull ? 'null-byte' : ''}>
                  {b.val}{i < 7 ? ' ' : ''}
                </span>
              ))}
            </span>
            <span className="hex-ascii">{row.ascii}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
