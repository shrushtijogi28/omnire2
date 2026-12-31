import { History, Trash2, ExternalLink } from 'lucide-react';
import { formatBytes } from '../engine/fileAnalyzer';

export default function HistoryView({ history, onOpenEntry, onDeleteEntry, onClearAll, onNavigate }) {
  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="section-header-row">
        <div className="section-header">
          <div className="section-kicker">05 · Session Project Database</div>
          <h1 className="section-title">Scan History</h1>
          <p className="section-subtitle">
            Stores only real file triage summaries generated in this browser via <span className="mono">localStorage</span>. Starts completely empty — shared team project database sync is on the roadmap once the backend is connected.
          </p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            id="history-clear-all-btn"
            className="btn btn-danger-ghost btn-sm"
            onClick={onClearAll}
          >
            <Trash2 size={14} /> Clear all history
          </button>
        )}
      </div>

      {history.length === 0 ? (
        <div className="surface">
          <div className="empty-state">
            <div className="empty-icon">
              <History size={20} />
            </div>
            <div className="empty-title">No files scanned yet</div>
            <div className="empty-desc">
              Upload a real file in the File Scanner to record its cryptographic hashes, detected format, entropy profile, and extracted observations here.
            </div>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => onNavigate('scanner')}
            >
              Open File Scanner
            </button>
          </div>
        </div>
      ) : (
        <div className="surface" style={{ overflow: 'hidden' }}>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>File</th>
                  <th>Detected Type</th>
                  <th>Size</th>
                  <th>Entropy</th>
                  <th>SHA-256 (prefix)</th>
                  <th>Scanned</th>
                  <th style={{ width: 130 }}></th>
                </tr>
              </thead>
              <tbody>
                {history.map((entry) => (
                  <tr key={entry.id}>
                    <td>
                      <strong>{entry.file.name}</strong>
                    </td>
                    <td>
                      <span className="tag">{entry.format.category}</span>
                    </td>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                      {formatBytes(entry.file.size)}
                    </td>
                    <td
                      className="mono"
                      style={{ color: entry.entropy.overall >= 7.0 ? 'var(--amber)' : 'var(--accent)' }}
                    >
                      {entry.entropy.overall.toFixed(2)}
                    </td>
                    <td className="mono" style={{ fontSize: '12px' }}>
                      {entry.hashes.sha256.slice(0, 14)}…
                    </td>
                    <td style={{ whiteSpace: 'nowrap', fontSize: '12px', color: 'var(--text-muted)' }}>
                      {new Date(entry.analyzedAt).toLocaleString()}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: '4px', justifyContent: 'flex-end' }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => onOpenEntry(entry)}
                        >
                          <ExternalLink size={13} /> Open
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger-ghost btn-sm"
                          onClick={() => onDeleteEntry(entry.id)}
                          aria-label={`Delete scan record for ${entry.file.name}`}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
