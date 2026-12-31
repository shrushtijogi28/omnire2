import { useRef, useState } from 'react';
import { Puzzle, Upload, Trash2, AlertTriangle, CheckCircle2 } from 'lucide-react';

const REQUIRED_FIELDS = ['name', 'version', 'architecture'];

export default function PluginsView() {
  const inputRef = useRef(null);
  const [manifests, setManifests] = useState([]);
  const [error, setError] = useState('');

  const handleLoadManifest = async (file) => {
    setError('');
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        setError(`"${file.name}" must contain a JSON object describing the plugin manifest.`);
        return;
      }
      const missing = REQUIRED_FIELDS.filter((k) => !parsed[k] || typeof parsed[k] !== 'string');
      setManifests((prev) => [
        {
          id: `${file.name}-${Date.now()}`,
          fileName: file.name,
          loadedAt: Date.now(),
          valid: missing.length === 0,
          missing,
          data: parsed,
        },
        ...prev,
      ]);
    } catch {
      setError(`Could not parse "${file.name}" as valid JSON.`);
    }
  };

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
      <div className="section-header-row">
        <div className="section-header">
          <div className="section-kicker">04 · Plugin Extensibility</div>
          <h1 className="section-title">Plugin Registry</h1>
          <p className="section-subtitle">
            New architectures and analysis passes plug in without modifying the OmniRE core. No sample or placeholder plugins are pre-loaded; load a real local <span className="mono">.json</span> plugin manifest to validate it against the planned interface.
          </p>
        </div>

        <div>
          <input
            ref={inputRef}
            id="plugin-manifest-input"
            type="file"
            accept=".json,application/json"
            style={{ display: 'none' }}
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleLoadManifest(f);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            id="plugin-upload-btn"
            className="btn btn-primary btn-sm"
            onClick={() => inputRef.current?.click()}
          >
            <Upload size={14} /> Validate manifest JSON
          </button>
        </div>
      </div>

      {error && (
        <div className="notice notice-danger" role="alert">
          <AlertTriangle size={18} className="notice-icon" />
          <div>{error}</div>
        </div>
      )}

      {manifests.length === 0 ? (
        <div className="surface">
          <div className="empty-state">
            <div className="empty-icon">
              <Puzzle size={20} />
            </div>
            <div className="empty-title">No plugins installed</div>
            <div className="empty-desc">
              Runtime plugin execution connects in the backend phase. Upload a local manifest JSON file above to validate its structure in the frontend right now.
            </div>
          </div>
        </div>
      ) : (
        <div className="surface" style={{ overflow: 'hidden' }}>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Manifest File</th>
                  <th>Plugin Name</th>
                  <th>Version</th>
                  <th>Target Arch</th>
                  <th>Validation</th>
                  <th style={{ width: 64 }}></th>
                </tr>
              </thead>
              <tbody>
                {manifests.map((m) => (
                  <tr key={m.id}>
                    <td className="mono" style={{ fontSize: '12px' }}>{m.fileName}</td>
                    <td><strong>{m.data.name || '—'}</strong></td>
                    <td className="mono">{m.data.version || '—'}</td>
                    <td className="mono">{m.data.architecture || '—'}</td>
                    <td>
                      {m.valid ? (
                        <span className="tag tag-accent">
                          <CheckCircle2 size={12} /> Valid schema
                        </span>
                      ) : (
                        <span className="tag tag-amber">
                          Missing: {m.missing.join(', ')}
                        </span>
                      )}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger-ghost btn-sm"
                        onClick={() => setManifests((prev) => prev.filter((item) => item.id !== m.id))}
                        aria-label={`Remove ${m.fileName}`}
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="surface surface-padded" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
        <h2 style={{ fontSize: '15px' }}>Expected Manifest Contract</h2>
        <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
          Required string keys for frontend schema validation (custom VM and architecture loaders):
        </p>
        <div className="surface-elevated table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Field</th>
                <th>Type</th>
                <th>Requirement</th>
                <th>Purpose</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="mono" style={{ color: 'var(--accent)' }}>name</td>
                <td className="mono">string</td>
                <td>Required</td>
                <td>Unique display identifier for the architecture or analyzer plugin</td>
              </tr>
              <tr>
                <td className="mono" style={{ color: 'var(--accent)' }}>version</td>
                <td className="mono">string</td>
                <td>Required</td>
                <td>Semantic version string declared by the plugin author</td>
              </tr>
              <tr>
                <td className="mono" style={{ color: 'var(--accent)' }}>architecture</td>
                <td className="mono">string</td>
                <td>Required</td>
                <td>Target ISA or format handled (for example, x86-64 or custom VM)</td>
              </tr>
              <tr>
                <td className="mono" style={{ color: 'var(--text-primary)' }}>entry</td>
                <td className="mono">string</td>
                <td>Optional</td>
                <td>Backend module entry point path when runtime loading is enabled</td>
              </tr>
              <tr>
                <td className="mono" style={{ color: 'var(--text-primary)' }}>description</td>
                <td className="mono">string</td>
                <td>Optional</td>
                <td>Brief summary of what analysis pass the plugin provides</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
