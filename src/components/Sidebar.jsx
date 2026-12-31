import {
  ShieldAlert,
  Cpu,
  Network,
  Puzzle,
  History,
  Layers,
  X,
} from 'lucide-react';
import { getEngineStatus } from '../engine/apiConfig';

export const NAV_GROUPS = [
  {
    label: 'Analysis',
    items: [
      { id: 'scanner', label: 'File Scanner', icon: ShieldAlert, kicker: '01 · TRIAGE' },
      { id: 'disasm', label: 'Disassembly & CFG', icon: Cpu, kicker: '02 · STATIC & EMULATION' },
      { id: 'protocol', label: 'Protocol Trace', icon: Network, kicker: '03 · FORMAT REVERSING' },
    ],
  },
  {
    label: 'Workspace',
    items: [
      { id: 'plugins', label: 'Plugins', icon: Puzzle, kicker: '04 · EXTENSIBILITY' },
      { id: 'history', label: 'Scan History', icon: History, kicker: '05 · SESSION DB', badgeKey: 'historyCount' },
    ],
  },
  {
    label: 'Platform',
    items: [
      { id: 'overview', label: 'Overview & Specs', icon: Layers, kicker: '06 · OMNIRE DECK' },
    ],
  },
];

export default function Sidebar({ activeView, onSelect, historyCount, mobileOpen, onCloseMobile }) {
  const status = getEngineStatus();

  return (
    <>
      <div
        className={`sidebar-backdrop ${mobileOpen ? 'open' : ''}`}
        onClick={onCloseMobile}
        aria-hidden="true"
      />
      <aside className={`sidebar ${mobileOpen ? 'open' : ''}`} aria-label="Primary Navigation">
        <div className="sidebar-header">
          <div>
            <button
              type="button"
              id="nav-brand-home"
              className="brand-mark"
              onClick={() => {
                onSelect('scanner');
                onCloseMobile();
              }}
            >
              <span className="brand-omni">Omni</span>
              <span className="brand-re">RE</span>
            </button>
            <div className="brand-sub">Reverse Engineering Suite</div>
          </div>
          {mobileOpen && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={onCloseMobile}
              aria-label="Close navigation menu"
            >
              <X size={18} />
            </button>
          )}
        </div>

        <nav className="sidebar-nav">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <div className="nav-group-label">{group.label}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activeView === item.id;
                const badgeVal = item.badgeKey === 'historyCount' && historyCount > 0 ? historyCount : null;
                return (
                  <button
                    key={item.id}
                    type="button"
                    id={`nav-${item.id}`}
                    className={`nav-item ${active ? 'active' : ''}`}
                    onClick={() => {
                      onSelect(item.id);
                      onCloseMobile();
                    }}
                    aria-current={active ? 'page' : undefined}
                  >
                    <span className="nav-item-left">
                      <Icon size={16} strokeWidth={1.9} />
                      <span>{item.label}</span>
                    </span>
                    {badgeVal !== null && <span className="nav-badge">{badgeVal}</span>}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="backend-card">
            <div className="backend-card-head">
              <span className={`status-dot ${status.connected ? 'green' : 'amber'}`} />
              <span>{status.connected ? 'Backend Connected' : 'Backend Standby'}</span>
            </div>
            <div className="backend-card-desc">
              {status.connected
                ? 'Live scanning engines available.'
                : 'Client-side static triage is active. AV, YARA, sandbox, and CFG engines await API connection.'}
            </div>
          </div>
          <div className="sidebar-meta">
            <span>Frontend v0.1</span>
            <span>GPLv2 Target</span>
          </div>
        </div>
      </aside>
    </>
  );
}
