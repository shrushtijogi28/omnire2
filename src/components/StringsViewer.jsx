import { useState, useMemo } from 'react';
import { Search } from 'lucide-react';
import { formatOffset } from '../engine/fileAnalyzer';

const KIND_LABELS = {
  keyword: { label: 'TOKEN', cls: 'tag-amber' },
  url: { label: 'URL', cls: 'tag-info' },
  ip: { label: 'IPv4', cls: 'tag-info' },
  email: { label: 'EMAIL', cls: 'tag-info' },
  path: { label: 'PATH', cls: 'tag-accent' },
  ascii: { label: 'ASCII', cls: '' },
};

export default function StringsViewer({ strings = [], stats }) {
  const [filter, setFilter] = useState('all');
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return strings.filter((s) => {
      if (filter !== 'all' && s.kind !== filter) return false;
      if (q && !s.value.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [strings, filter, query]);

  const filters = [
    { id: 'all', label: `All (${strings.length})` },
    { id: 'keyword', label: `Notable Tokens (${stats?.keywords || 0})` },
    { id: 'url', label: `URLs (${stats?.urls || 0})` },
    { id: 'ip', label: `IPv4 (${stats?.ips || 0})` },
    { id: 'path', label: `Paths (${stats?.paths || 0})` },
    { id: 'email', label: `Emails (${stats?.emails || 0})` },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
      <div style={{ display: 'flex', gap: '12px', alignItems: 'center', flexWrap: 'wrap' }}>
        <div className="search-box">
          <Search size={15} />
          <input
            type="text"
            className="input-field"
            placeholder="Filter extracted strings…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter extracted strings"
          />
        </div>
        <div className="pill-group">
          {filters.map((f) => (
            <button
              key={f.id}
              type="button"
              className={`filter-pill ${filter === f.id ? 'active' : ''}`}
              onClick={() => setFilter(f.id)}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {(stats?.capped || stats?.partialScan) && (
        <div className="notice notice-amber" style={{ fontSize: '12.5px' }}>
          <div>
            {stats.partialScan
              ? `Scanned first ${(stats.scannedBytes / (1024 * 1024)).toFixed(1)} MB of the file to keep browser performance responsive. `
              : ''}
            {stats.capped
              ? `Showing first ${strings.length} of ${stats.total.toLocaleString()} extracted printable ASCII strings (length ≥ 5).`
              : ''}
          </div>
        </div>
      )}

      <div className="surface" style={{ backgroundColor: 'var(--bg-inset)', overflow: 'hidden' }}>
        {filtered.length === 0 ? (
          <div className="empty-state" style={{ padding: '32px 20px' }}>
            <div className="empty-title">No matching strings</div>
            <div className="empty-desc">
              {strings.length === 0
                ? 'No printable ASCII strings of length 5 or greater were found in the uploaded file.'
                : 'Try clearing the search query or selecting a different category filter.'}
            </div>
          </div>
        ) : (
          <div style={{ maxHeight: '420px', overflowY: 'auto' }}>
            {filtered.slice(0, 300).map((item, idx) => {
              const meta = KIND_LABELS[item.kind] || KIND_LABELS.ascii;
              return (
                <div className="string-item" key={`${item.offset}-${idx}`}>
                  <span className="string-offset">{formatOffset(item.offset, 6)}</span>
                  <span className="string-kind">
                    <span className={`tag ${meta.cls}`} style={{ fontSize: '10px', padding: '1px 6px' }}>
                      {meta.label}
                    </span>
                  </span>
                  <span className="string-val">{item.value}</span>
                </div>
              );
            })}
            {filtered.length > 300 && (
              <div style={{ padding: '10px 14px', fontSize: '12px', color: 'var(--text-muted)', textAlign: 'center' }}>
                Showing first 300 matching rows. Refine your search filter to narrow results.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
